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

/**
 * OpenAICalculator normalizes response usage and request details for OpenAI models.
 */
public class OpenAICalculator implements ProviderCalculator {
    @Override
    public Usage normalize(String responseBody, String requestBody) throws Exception {
        JsonObject resp = JsonParser.parseString(responseBody).getAsJsonObject();
        
        String serviceTier = "";
        if (resp.has("service_tier") && !resp.get("service_tier").isJsonNull()) {
            String rawTier = resp.get("service_tier").getAsString();
            if ("flex".equals(rawTier) || "priority".equals(rawTier) || "batch".equals(rawTier)) {
                serviceTier = rawTier;
            }
        }
        
        long promptTokens = 0;
        long completionTokens = 0;
        long totalTokens = 0;
        long cachedTokens = 0;
        long audioInputTokens = 0;
        long audioOutputTokens = 0;
        long reasoningTokens = 0;
        
        if (resp.has("usage") && resp.get("usage").isJsonObject()) {
            JsonObject usage = resp.getAsJsonObject("usage");
            if (usage.has("prompt_tokens") && !usage.get("prompt_tokens").isJsonNull()) {
                promptTokens = usage.get("prompt_tokens").getAsLong();
            }
            if (usage.has("completion_tokens") && !usage.get("completion_tokens").isJsonNull()) {
                completionTokens = usage.get("completion_tokens").getAsLong();
            }
            if (usage.has("total_tokens") && !usage.get("total_tokens").isJsonNull()) {
                totalTokens = usage.get("total_tokens").getAsLong();
            }
            
            if (usage.has("prompt_tokens_details") && usage.get("prompt_tokens_details").isJsonObject()) {
                JsonObject details = usage.getAsJsonObject("prompt_tokens_details");
                if (details.has("cached_tokens") && !details.get("cached_tokens").isJsonNull()) {
                    cachedTokens = details.get("cached_tokens").getAsLong();
                }
                if (details.has("audio_tokens") && !details.get("audio_tokens").isJsonNull()) {
                    audioInputTokens = details.get("audio_tokens").getAsLong();
                }
            }
            if (usage.has("completion_tokens_details") && usage.get("completion_tokens_details").isJsonObject()) {
                JsonObject details = usage.getAsJsonObject("completion_tokens_details");
                if (details.has("reasoning_tokens") && !details.get("reasoning_tokens").isJsonNull()) {
                    reasoningTokens = details.get("reasoning_tokens").getAsLong();
                }
                if (details.has("audio_tokens") && !details.get("audio_tokens").isJsonNull()) {
                    audioOutputTokens = details.get("audio_tokens").getAsLong();
                }
            }
        }
        
        long webSearchRequests = 0;
        if (resp.has("choices") && resp.get("choices").isJsonArray()) {
            JsonArray choices = resp.getAsJsonArray("choices");
            outerLoop:
            for (JsonElement choiceEl : choices) {
                if (choiceEl.isJsonObject()) {
                    JsonObject choice = choiceEl.getAsJsonObject();
                    if (choice.has("message") && choice.get("message").isJsonObject()) {
                        JsonObject message = choice.getAsJsonObject("message");
                        if (message.has("annotations") && message.get("annotations").isJsonArray()) {
                            JsonArray annotations = message.getAsJsonArray("annotations");
                            for (JsonElement annEl : annotations) {
                                if (annEl.isJsonObject()) {
                                    JsonObject ann = annEl.getAsJsonObject();
                                    if (ann.has("type") && "url_citation".equals(ann.get("type").getAsString())) {
                                        webSearchRequests = 1;
                                        break outerLoop;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        
        String searchContextSize = "";
        if (webSearchRequests > 0 && requestBody != null && !requestBody.trim().isEmpty()) {
            try {
                JsonObject req = JsonParser.parseString(requestBody).getAsJsonObject();
                if (req.has("web_search_options") && req.get("web_search_options").isJsonObject()) {
                    JsonObject opt = req.getAsJsonObject("web_search_options");
                    if (opt.has("search_context_size") && !opt.get("search_context_size").isJsonNull()) {
                        searchContextSize = opt.get("search_context_size").getAsString();
                    }
                }
            } catch (Exception ignored) {
            }
        }
        
        Usage usage = new Usage();
        usage.setPromptTokens(promptTokens);
        usage.setCompletionTokens(completionTokens);
        usage.setTotalTokens(totalTokens);
        usage.setCachedReadTokens(cachedTokens);
        usage.setAudioInputTokens(audioInputTokens);
        usage.setAudioOutputTokens(audioOutputTokens);
        usage.setReasoningTokens(reasoningTokens);
        usage.setServiceTier(serviceTier);
        usage.setWebSearchRequests(webSearchRequests);
        usage.setSearchContextSize(searchContextSize);
        return usage;
    }

    @Override
    public double adjust(double baseCost, Usage usage, ModelPricing pricing) {
        return baseCost;
    }
}
