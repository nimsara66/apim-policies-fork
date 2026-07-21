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

/**
 * MistralCalculator normalizes usage statistics for Mistral models.
 */
public class MistralCalculator implements ProviderCalculator {
    @Override
    public Usage normalize(String responseBody, String requestBody) throws Exception {
        JsonObject resp = JsonParser.parseString(responseBody).getAsJsonObject();
        
        long promptTokens = 0;
        long completionTokens = 0;
        long totalTokens = 0;
        double audioInputSeconds = 0;
        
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
            if (usage.has("prompt_audio_seconds") && !usage.get("prompt_audio_seconds").isJsonNull()) {
                audioInputSeconds = usage.get("prompt_audio_seconds").getAsDouble();
            }
        }
        
        Usage usage = new Usage();
        usage.setPromptTokens(promptTokens);
        usage.setCompletionTokens(completionTokens);
        usage.setTotalTokens(totalTokens);
        usage.setAudioInputSeconds(audioInputSeconds);
        return usage;
    }

    @Override
    public double adjust(double baseCost, Usage usage, ModelPricing pricing) {
        return baseCost;
    }
}
