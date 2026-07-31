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

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.util.Locale;

/**
 * GeminiCalculator normalizes usageMetadata and grounding metadata for Gemini and Vertex AI models.
 */
public class GeminiCalculator implements ProviderCalculator {
    @Override
    public Usage normalize(String responseBody, String requestBody) throws Exception {
        JsonObject resp = JsonParser.parseString(responseBody).getAsJsonObject();
        
        long promptTokenCount = 0;
        long candidatesTokenCount = 0;
        long totalTokenCount = 0;
        long thoughtsTokenCount = 0;
        long cachedContentTokenCount = 0;
        long toolUsePromptTokenCount = 0;
        String trafficType = "";
        
        JsonArray promptTokensDetails = null;
        JsonArray cacheTokensDetails = null;
        JsonArray candidatesTokensDetails = null;
        JsonArray responseTokensDetails = null;
        long responseTokenCount = 0;
        
        if (resp.has("usageMetadata") && resp.get("usageMetadata").isJsonObject()) {
            JsonObject m = resp.getAsJsonObject("usageMetadata");
            promptTokenCount = getLong(m, "promptTokenCount");
            candidatesTokenCount = getLong(m, "candidatesTokenCount");
            totalTokenCount = getLong(m, "totalTokenCount");
            thoughtsTokenCount = getLong(m, "thoughtsTokenCount");
            cachedContentTokenCount = getLong(m, "cachedContentTokenCount");
            toolUsePromptTokenCount = getLong(m, "toolUsePromptTokenCount");
            trafficType = getString(m, "trafficType");
            responseTokenCount = getLong(m, "responseTokenCount");
            
            promptTokensDetails = getArray(m, "promptTokensDetails");
            cacheTokensDetails = getArray(m, "cacheTokensDetails");
            candidatesTokensDetails = getArray(m, "candidatesTokensDetails");
            responseTokensDetails = getArray(m, "responseTokensDetails");
        }
        
        long rawAudioIn = extractModalityTokens(promptTokensDetails, "AUDIO");
        long rawImageIn = extractModalityTokens(promptTokensDetails, "IMAGE");
        
        long cachedAudioIn = extractModalityTokens(cacheTokensDetails, "AUDIO");
        long cachedImageIn = extractModalityTokens(cacheTokensDetails, "IMAGE");
        
        long audioIn = Math.max(0, rawAudioIn - cachedAudioIn);
        long imageIn = Math.max(0, rawImageIn - cachedImageIn);
        
        long audioOut = extractModalityTokens(candidatesTokensDetails, "AUDIO");
        long imageOut = extractModalityTokens(candidatesTokensDetails, "IMAGE");

        // Gemini Live reports output audio in responseTokensDetails instead of
        // candidatesTokensDetails. When that entry is present it is authoritative and
        // overrides the candidates value -- including when it is explicitly zero.
        Long liveAudioOut = findModalityTokens(responseTokensDetails, "AUDIO");
        if (liveAudioOut != null) {
            audioOut = liveAudioOut;
        }
        
        long completionTokens = candidatesTokenCount;
        if (responseTokenCount > 0) {
            completionTokens = responseTokenCount;
        }
        
        if (thoughtsTokenCount > 0) {
            boolean isInclusive = (promptTokenCount + candidatesTokenCount) == totalTokenCount;
            if (!isInclusive) {
                completionTokens += thoughtsTokenCount;
            }
        }
        
        String serviceTier = "";
        if ("ON_DEMAND_PRIORITY".equals(trafficType)) {
            serviceTier = "priority";
        } else if ("FLEX".equals(trafficType) || "BATCH".equals(trafficType)) {
            serviceTier = "flex";
        }
        
        long webSearchRequests = 0;
        if (resp.has("candidates") && resp.get("candidates").isJsonArray()) {
            JsonArray candidates = resp.getAsJsonArray("candidates");
            for (JsonElement candEl : candidates) {
                if (candEl.isJsonObject()) {
                    JsonObject cand = candEl.getAsJsonObject();
                    if (cand.has("groundingMetadata") && cand.get("groundingMetadata").isJsonObject()) {
                        JsonObject gm = cand.getAsJsonObject("groundingMetadata");
                        if (gm.has("webSearchQueries") && gm.get("webSearchQueries").isJsonArray()) {
                            webSearchRequests += gm.getAsJsonArray("webSearchQueries").size();
                        }
                    }
                }
            }
        }
        
        Usage usage = new Usage();
        usage.setPromptTokens(promptTokenCount);
        usage.setCompletionTokens(completionTokens);
        usage.setTotalTokens(totalTokenCount);
        usage.setReasoningTokens(thoughtsTokenCount);
        usage.setCachedReadTokens(cachedContentTokenCount);
        usage.setCachedAudioInputTokens(cachedAudioIn);
        usage.setAudioInputTokens(audioIn);
        usage.setAudioOutputTokens(audioOut);
        usage.setImageOutputTokens(imageOut);
        usage.setToolUsePromptTokens(toolUsePromptTokenCount);
        usage.setServiceTier(serviceTier);
        usage.setGeminiWebSearchRequests(webSearchRequests);
        return usage;
    }
    
    /**
     * Returns the token count for the given modality, or 0 when the modality is absent.
     */
    private long extractModalityTokens(JsonArray arr, String modality) {
        Long value = findModalityTokens(arr, modality);
        return value != null ? value : 0L;
    }

    /**
     * Finds the token count for the given modality, or {@code null} when the modality is
     * not present at all. Distinguishing "absent" from "zero" matters for the Gemini Live
     * responseTokensDetails override.
     *
     * <p>When a modality appears more than once the last occurrence wins, matching the
     * reference implementation.</p>
     */
    private Long findModalityTokens(JsonArray arr, String modality) {
        if (arr == null) {
            return null;
        }
        Long value = null;
        for (JsonElement el : arr) {
            if (el.isJsonObject()) {
                JsonObject obj = el.getAsJsonObject();
                if (obj.has("modality") && modality.equals(getString(obj, "modality"))) {
                    value = getLong(obj, "tokenCount");
                }
            }
        }
        return value;
    }
    
    private long getLong(JsonObject obj, String member) {
        if (obj != null && obj.has(member) && !obj.get(member).isJsonNull()) {
            return obj.get(member).getAsLong();
        }
        return 0;
    }
    
    private String getString(JsonObject obj, String member) {
        if (obj != null && obj.has(member) && !obj.get(member).isJsonNull()) {
            return obj.get(member).getAsString();
        }
        return "";
    }
    
    private JsonArray getArray(JsonObject obj, String member) {
        if (obj != null && obj.has(member) && obj.get(member).isJsonArray()) {
            return obj.getAsJsonArray(member);
        }
        return null;
    }

    @Override
    public double adjust(double baseCost, Usage usage, ModelPricing pricing) {
        double total = baseCost;
        double groundingCostPerQuery = 35e-3; // $0.035
        if (usage.getGeminiWebSearchRequests() > 0) {
            String provider = pricing.getProvider() != null ? pricing.getProvider() : "";
            if (provider.toLowerCase(Locale.US).startsWith("vertex_ai")) {
                total += groundingCostPerQuery;
            } else {
                total += usage.getGeminiWebSearchRequests() * groundingCostPerQuery;
            }
        }
        return total;
    }
}
