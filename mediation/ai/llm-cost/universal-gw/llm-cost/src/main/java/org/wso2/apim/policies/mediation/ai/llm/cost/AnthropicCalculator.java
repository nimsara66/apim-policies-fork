/*
  ~ Copyright (c) 2026, WSO2 LLC. (http://www.wso2.org) All Rights Reserved.
  ~
  ~ Licensed under the Apache License, Version 2.0 (the "License");
  ~ you may not use this file except in compliance with the License.
  ~ You may obtain a copy of the License at
  ~
  ~ http://www.apache.org/licenses/LICENSE-2.0
  ~
  ~ Unless required by applicable law or agreed to in writing, software
  ~ distributed under the License is distributed on an "AS IS" BASIS,
  ~ WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
  ~ See the License for the specific language governing permissions and
  ~ limitations under the License.
  */

package org.wso2.apim.policies.mediation.ai.llm.cost;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.util.Locale;

/**
 * AnthropicCalculator normalizes token usage metrics for Anthropic models and handles geo/speed adjustments.
 */
public class AnthropicCalculator implements ProviderCalculator {
    @Override
    public Usage normalize(String responseBody, String requestBody) throws Exception {
        JsonObject resp = JsonParser.parseString(responseBody).getAsJsonObject();
        
        long inputTokens = 0;
        long outputTokens = 0;
        long cacheCreationTokens = 0;
        long cacheReadTokens = 0;
        String inferenceGeo = "";
        long ephemeral5m = 0;
        long ephemeral1h = 0;
        boolean hasCacheCreationDetails = false;
        long webSearchRequests = 0;
        
        JsonObject usageObj = null;
        if (resp.has("usage") && resp.get("usage").isJsonObject()) {
            usageObj = resp.getAsJsonObject("usage");
        }
        
        JsonObject msgUsageObj = null;
        if (resp.has("message") && resp.get("message").isJsonObject()) {
            JsonObject message = resp.getAsJsonObject("message");
            if (message.has("usage") && message.get("usage").isJsonObject()) {
                msgUsageObj = message.getAsJsonObject("usage");
            }
        }
        
        // Anthropic may report usage in two places: a top-level "usage" object and a
        // "message.usage" envelope. Hoist from the envelope whenever the top-level value
        // is absent OR zero -- a present-but-zero field must not mask a real value in the
        // envelope, otherwise the entire input side of the request is billed as free.
        inputTokens = coalesce(getLong(usageObj, "input_tokens", 0), getLong(msgUsageObj, "input_tokens", 0));
        outputTokens = coalesce(getLong(usageObj, "output_tokens", 0), getLong(msgUsageObj, "output_tokens", 0));
        cacheCreationTokens = coalesce(getLong(usageObj, "cache_creation_input_tokens", 0),
                getLong(msgUsageObj, "cache_creation_input_tokens", 0));
        cacheReadTokens = coalesce(getLong(usageObj, "cache_read_input_tokens", 0),
                getLong(msgUsageObj, "cache_read_input_tokens", 0));
        inferenceGeo = getString(usageObj, "inference_geo", getString(msgUsageObj, "inference_geo", ""));
        
        JsonObject cc = getObject(usageObj, "cache_creation");
        if (cc == null) {
            cc = getObject(msgUsageObj, "cache_creation");
        }
        if (cc != null) {
            ephemeral5m = getLong(cc, "ephemeral_5m_input_tokens", 0);
            ephemeral1h = getLong(cc, "ephemeral_1h_input_tokens", 0);
            hasCacheCreationDetails = true;
        }
        
        JsonObject stu = getObject(usageObj, "server_tool_use");
        if (stu == null) {
            stu = getObject(msgUsageObj, "server_tool_use");
        }
        if (stu != null) {
            webSearchRequests = getLong(stu, "web_search_requests", 0);
        }
        
        String speed = "";
        String searchContextSize = "";
        if (requestBody != null && !requestBody.trim().isEmpty()) {
            try {
                JsonObject req = JsonParser.parseString(requestBody).getAsJsonObject();
                if (req.has("speed") && !req.get("speed").isJsonNull()) {
                    speed = req.get("speed").getAsString();
                }
                if (req.has("web_search_options") && req.get("web_search_options").isJsonObject()) {
                    JsonObject opt = req.getAsJsonObject("web_search_options");
                    if (opt.has("search_context_size") && !opt.get("search_context_size").isJsonNull()) {
                        searchContextSize = opt.get("search_context_size").getAsString();
                    }
                }
            } catch (Exception ignored) {
            }
        }
        
        long total = inputTokens + outputTokens;
        long inputForTiering = inputTokens + cacheCreationTokens + cacheReadTokens;
        long cacheWrite5m = hasCacheCreationDetails ? ephemeral5m : cacheCreationTokens;
        long cacheWrite1hr = hasCacheCreationDetails ? ephemeral1h : 0;
        long promptTokens = inputTokens + cacheCreationTokens + cacheReadTokens;
        
        Usage usage = new Usage();
        usage.setPromptTokens(promptTokens);
        usage.setCompletionTokens(outputTokens);
        usage.setTotalTokens(total);
        usage.setInputTokensForTiering(inputForTiering);
        usage.setCachedReadTokens(cacheReadTokens);
        usage.setCacheWriteTokens(cacheWrite5m);
        usage.setCacheWrite1hrTokens(cacheWrite1hr);
        usage.setInferenceGeo(inferenceGeo);
        usage.setSpeed(speed);
        usage.setWebSearchRequests(webSearchRequests);
        usage.setSearchContextSize(searchContextSize);
        return usage;
    }
    
    /**
     * Returns {@code primary} unless it is zero, in which case {@code fallback} is used.
     */
    private long coalesce(long primary, long fallback) {
        return primary != 0 ? primary : fallback;
    }

    private long getLong(JsonObject obj, String member, long fallback) {
        if (obj != null && obj.has(member) && !obj.get(member).isJsonNull()) {
            return obj.get(member).getAsLong();
        }
        return fallback;
    }
    
    private String getString(JsonObject obj, String member, String fallback) {
        if (obj != null && obj.has(member) && !obj.get(member).isJsonNull()) {
            return obj.get(member).getAsString();
        }
        return fallback;
    }
    
    private JsonObject getObject(JsonObject obj, String member) {
        if (obj != null && obj.has(member) && obj.get(member).isJsonObject()) {
            return obj.getAsJsonObject(member);
        }
        return null;
    }

    @Override
    public double adjust(double baseCost, Usage usage, ModelPricing pricing) {
        String geo = usage.getInferenceGeo().toLowerCase(Locale.US);
        boolean isGeoRouted = !geo.isEmpty() && !"global".equals(geo) && !"not_available".equals(geo);
        boolean isFastMode = "fast".equalsIgnoreCase(usage.getSpeed());
        
        if (!isGeoRouted && !isFastMode) {
            return baseCost;
        }
        
        if (pricing.getProviderSpecificEntry() == null || pricing.getProviderSpecificEntry().isEmpty()) {
            return baseCost;
        }
        
        double multiplier = 1.0;
        if (isGeoRouted) {
            if (pricing.getProviderSpecificEntry().containsKey(geo)) {
                multiplier *= pricing.getProviderSpecificEntry().get(geo);
            }
        }
        if (isFastMode) {
            if (pricing.getProviderSpecificEntry().containsKey("fast")) {
                multiplier *= pricing.getProviderSpecificEntry().get("fast");
            }
        }
        
        if (multiplier == 1.0) {
            return baseCost;
        }
        
        // Resolve cache rates
        double cacheReadRate = pricing.getCacheReadInputTokenCost();
        double cacheWrite5mRate = pricing.getCacheCreationInputTokenCost();
        double cacheWrite1hrRate = pricing.getCacheCreationInputTokenCostAbove1hr();
        if (cacheWrite1hrRate == 0) {
            cacheWrite1hrRate = cacheWrite5mRate;
        }
        
        if (usage.getInputTokensForTiering() > 200000 && pricing.getInputCostPerTokenAbove200k() > 0) {
            if (pricing.getCacheReadInputTokenCostAbove200k() > 0) {
                cacheReadRate = pricing.getCacheReadInputTokenCostAbove200k();
            }
            if (pricing.getCacheCreationInputTokenCostAbove200k() > 0) {
                cacheWrite5mRate = pricing.getCacheCreationInputTokenCostAbove200k();
                cacheWrite1hrRate = pricing.getCacheCreationInputTokenCostAbove200k();
            }
        }
        
        double cacheCost = usage.getCachedReadTokens() * cacheReadRate +
                           usage.getCacheWriteTokens() * cacheWrite5mRate +
                           usage.getCacheWrite1hrTokens() * cacheWrite1hrRate;
                           
        double webSearchCost = 0;
        if (usage.getWebSearchRequests() > 0) {
            if (pricing.getSearchContextCostPerQuery() != null && !pricing.getSearchContextCostPerQuery().isEmpty()) {
                String size = usage.getSearchContextSize();
                if (size == null || size.isEmpty()) {
                    size = "medium";
                }
                String key = "search_context_size_" + size;
                if (pricing.getSearchContextCostPerQuery().containsKey(key)) {
                    webSearchCost = usage.getWebSearchRequests() * pricing.getSearchContextCostPerQuery().get(key);
                }
            } else if (pricing.getWebSearchCostPerRequest() > 0) {
                webSearchCost = usage.getWebSearchRequests() * pricing.getWebSearchCostPerRequest();
            }
        }
        
        double nonCacheCost = baseCost - cacheCost - webSearchCost;
        if (nonCacheCost < 0) {
            nonCacheCost = 0;
        }
        
        return nonCacheCost * multiplier + cacheCost + webSearchCost;
    }
}
