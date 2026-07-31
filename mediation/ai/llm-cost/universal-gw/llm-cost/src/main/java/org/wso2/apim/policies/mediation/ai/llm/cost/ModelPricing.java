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

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import java.util.HashMap;
import java.util.Map;

/**
 * ModelPricing holds all cost rate fields for a single model entry.
 * Fields map directly to keys in model_prices.json.
 */
public class ModelPricing {
    private String provider;

    // Standard token rates (per token, not per 1k)
    private double inputCostPerToken;
    private double outputCostPerToken;

    // Tiered rates - above 128k context window
    private double inputCostPerTokenAbove128k;
    private double outputCostPerTokenAbove128k;

    // Tiered rates - above 200k context window
    private double inputCostPerTokenAbove200k;
    private double outputCostPerTokenAbove200k;

    // Tiered rates - above 272k context window
    private double inputCostPerTokenAbove272k;
    private double outputCostPerTokenAbove272k;

    // Priority service rates
    private double inputCostPerTokenPriority;
    private double outputCostPerTokenPriority;
    private double cacheReadInputTokenCostPriority;
    private double inputCostPerTokenAbove200kPriority;
    private double outputCostPerTokenAbove200kPriority;
    private double cacheReadInputTokenCostAbove200kPriority;
    private double inputCostPerAudioTokenPriority;
    private double inputCostPerTokenAbove272kPriority;
    private double outputCostPerTokenAbove272kPriority;
    private double cacheReadInputTokenCostAbove272kPriority;

    // Flex service rates
    private double inputCostPerTokenFlex;
    private double outputCostPerTokenFlex;
    private double cacheReadInputTokenCostFlex;

    // Caching rates
    private double cacheReadInputTokenCost;
    private double cacheCreationInputTokenCost;
    private double cacheCreationInputTokenCostAbove1hr;
    private double cacheReadInputTokenCostAbove200k;
    private double cacheCreationInputTokenCostAbove200k;
    private double cacheReadInputTokenCostAbove272k;
    private double cacheReadInputTokenCostPerAudioToken;

    // Reasoning rates
    private double outputCostPerReasoningToken;

    // Batches rates
    private double inputCostPerTokenBatches;
    private double outputCostPerTokenBatches;

    // Audio/Modality rates
    private double inputCostPerAudioToken;
    private double outputCostPerAudioToken;
    private double outputCostPerImageToken;
    private double inputCostPerAudioPerSecond;
    private double inputCostPerCharacter;
    private double inputCostPerSecond;
    private double outputCostPerSecond;
    private double inputCostPerImage;
    private double inputCostPerPixel;
    private double outputCostPerPixel;
    private double outputCostPerVideoPerSecond;

    // Tools & Assistants rates
    private double codeInterpreterCostPerSession;
    private Map<String, Double> searchContextCostPerQuery = new HashMap<>();
    private double webSearchCostPerRequest;

    // Adjustments & Limits
    private Map<String, Double> providerSpecificEntry = new HashMap<>();
    private long maxInputTokens;
    private long maxTokens;

    /**
     * Parses a JsonObject into a ModelPricing instance manually to avoid dependency issues.
     */
    public static ModelPricing fromJsonObject(JsonObject obj) {
        ModelPricing p = new ModelPricing();
        if (obj == null) return p;

        p.provider = getString(obj, "provider");
        p.inputCostPerToken = getDouble(obj, "input_cost_per_token");
        p.outputCostPerToken = getDouble(obj, "output_cost_per_token");

        p.inputCostPerTokenAbove128k = getDouble(obj, "input_cost_per_token_above_128k_tokens");
        p.outputCostPerTokenAbove128k = getDouble(obj, "output_cost_per_token_above_128k_tokens");

        p.inputCostPerTokenAbove200k = getDouble(obj, "input_cost_per_token_above_200k_tokens");
        p.outputCostPerTokenAbove200k = getDouble(obj, "output_cost_per_token_above_200k_tokens");

        p.inputCostPerTokenAbove272k = getDouble(obj, "input_cost_per_token_above_272k_tokens");
        p.outputCostPerTokenAbove272k = getDouble(obj, "output_cost_per_token_above_272k_tokens");

        p.inputCostPerTokenPriority = getDouble(obj, "input_cost_per_token_priority");
        p.outputCostPerTokenPriority = getDouble(obj, "output_cost_per_token_priority");
        p.cacheReadInputTokenCostPriority = getDouble(obj, "cache_read_input_token_cost_priority");
        p.inputCostPerTokenAbove200kPriority = getDouble(obj, "input_cost_per_token_above_200k_tokens_priority");
        p.outputCostPerTokenAbove200kPriority = getDouble(obj, "output_cost_per_token_above_200k_tokens_priority");
        p.cacheReadInputTokenCostAbove200kPriority = getDouble(obj, "cache_read_input_token_cost_above_200k_tokens_priority");
        p.inputCostPerAudioTokenPriority = getDouble(obj, "input_cost_per_audio_token_priority");
        p.inputCostPerTokenAbove272kPriority = getDouble(obj, "input_cost_per_token_above_272k_tokens_priority");
        p.outputCostPerTokenAbove272kPriority = getDouble(obj, "output_cost_per_token_above_272k_tokens_priority");
        p.cacheReadInputTokenCostAbove272kPriority = getDouble(obj, "cache_read_input_token_cost_above_272k_tokens_priority");

        p.inputCostPerTokenFlex = getDouble(obj, "input_cost_per_token_flex");
        p.outputCostPerTokenFlex = getDouble(obj, "output_cost_per_token_flex");
        p.cacheReadInputTokenCostFlex = getDouble(obj, "cache_read_input_token_cost_flex");

        p.cacheReadInputTokenCost = getDouble(obj, "cache_read_input_token_cost");
        p.cacheCreationInputTokenCost = getDouble(obj, "cache_creation_input_token_cost");
        p.cacheCreationInputTokenCostAbove1hr = getDouble(obj, "cache_creation_input_token_cost_above_1hr");
        p.cacheReadInputTokenCostAbove200k = getDouble(obj, "cache_read_input_token_cost_above_200k_tokens");
        p.cacheCreationInputTokenCostAbove200k = getDouble(obj, "cache_creation_input_token_cost_above_200k_tokens");
        p.cacheReadInputTokenCostAbove272k = getDouble(obj, "cache_read_input_token_cost_above_272k_tokens");
        p.cacheReadInputTokenCostPerAudioToken = getDouble(obj, "cache_read_input_token_cost_per_audio_token");

        p.outputCostPerReasoningToken = getDouble(obj, "output_cost_per_reasoning_token");

        p.inputCostPerTokenBatches = getDouble(obj, "input_cost_per_token_batches");
        p.outputCostPerTokenBatches = getDouble(obj, "output_cost_per_token_batches");

        p.inputCostPerAudioToken = getDouble(obj, "input_cost_per_audio_token");
        p.outputCostPerAudioToken = getDouble(obj, "output_cost_per_audio_token");
        p.outputCostPerImageToken = getDouble(obj, "output_cost_per_image_token");
        p.inputCostPerAudioPerSecond = getDouble(obj, "input_cost_per_audio_per_second");
        p.inputCostPerCharacter = getDouble(obj, "input_cost_per_character");
        p.inputCostPerSecond = getDouble(obj, "input_cost_per_second");
        p.outputCostPerSecond = getDouble(obj, "output_cost_per_second");
        p.inputCostPerImage = getDouble(obj, "input_cost_per_image");
        p.inputCostPerPixel = getDouble(obj, "input_cost_per_pixel");
        p.outputCostPerPixel = getDouble(obj, "output_cost_per_pixel");
        p.outputCostPerVideoPerSecond = getDouble(obj, "output_cost_per_video_per_second");

        p.codeInterpreterCostPerSession = getDouble(obj, "code_interpreter_cost_per_session");
        p.webSearchCostPerRequest = getDouble(obj, "web_search_cost_per_request");

        p.searchContextCostPerQuery = getDoubleMap(obj, "search_context_cost_per_query");
        p.providerSpecificEntry = getDoubleMap(obj, "provider_specific_entry");

        p.maxInputTokens = getLong(obj, "max_input_tokens");
        p.maxTokens = getLong(obj, "max_tokens");

        return p;
    }

    private static String getString(JsonObject obj, String key) {
        return obj.has(key) && !obj.get(key).isJsonNull() ? obj.get(key).getAsString() : "";
    }

    private static double getDouble(JsonObject obj, String key) {
        return obj.has(key) && !obj.get(key).isJsonNull() ? obj.get(key).getAsDouble() : 0.0;
    }

    private static long getLong(JsonObject obj, String key) {
        return obj.has(key) && !obj.get(key).isJsonNull() ? obj.get(key).getAsLong() : 0L;
    }

    private static Map<String, Double> getDoubleMap(JsonObject obj, String key) {
        Map<String, Double> map = new HashMap<>();
        if (obj.has(key) && !obj.get(key).isJsonNull() && obj.get(key).isJsonObject()) {
            JsonObject sub = obj.getAsJsonObject(key);
            for (Map.Entry<String, JsonElement> entry : sub.entrySet()) {
                if (entry.getValue() != null && !entry.getValue().isJsonNull()) {
                    map.put(entry.getKey(), entry.getValue().getAsDouble());
                }
            }
        }
        return map;
    }

    // Getters and Setters
    public String getProvider() { return provider; }
    public void setProvider(String provider) { this.provider = provider; }

    public double getInputCostPerToken() { return inputCostPerToken; }
    public void setInputCostPerToken(double inputCostPerToken) { this.inputCostPerToken = inputCostPerToken; }

    public double getOutputCostPerToken() { return outputCostPerToken; }
    public void setOutputCostPerToken(double outputCostPerToken) { this.outputCostPerToken = outputCostPerToken; }

    public double getInputCostPerTokenAbove128k() { return inputCostPerTokenAbove128k; }
    public void setInputCostPerTokenAbove128k(double inputCostPerTokenAbove128k) { this.inputCostPerTokenAbove128k = inputCostPerTokenAbove128k; }

    public double getOutputCostPerTokenAbove128k() { return outputCostPerTokenAbove128k; }
    public void setOutputCostPerTokenAbove128k(double outputCostPerTokenAbove128k) { this.outputCostPerTokenAbove128k = outputCostPerTokenAbove128k; }

    public double getInputCostPerTokenAbove200k() { return inputCostPerTokenAbove200k; }
    public void setInputCostPerTokenAbove200k(double inputCostPerTokenAbove200k) { this.inputCostPerTokenAbove200k = inputCostPerTokenAbove200k; }

    public double getOutputCostPerTokenAbove200k() { return outputCostPerTokenAbove200k; }
    public void setOutputCostPerTokenAbove200k(double outputCostPerTokenAbove200k) { this.outputCostPerTokenAbove200k = outputCostPerTokenAbove200k; }

    public double getInputCostPerTokenAbove272k() { return inputCostPerTokenAbove272k; }
    public void setInputCostPerTokenAbove272k(double inputCostPerTokenAbove272k) { this.inputCostPerTokenAbove272k = inputCostPerTokenAbove272k; }

    public double getOutputCostPerTokenAbove272k() { return outputCostPerTokenAbove272k; }
    public void setOutputCostPerTokenAbove272k(double outputCostPerTokenAbove272k) { this.outputCostPerTokenAbove272k = outputCostPerTokenAbove272k; }

    public double getInputCostPerTokenPriority() { return inputCostPerTokenPriority; }
    public void setInputCostPerTokenPriority(double inputCostPerTokenPriority) { this.inputCostPerTokenPriority = inputCostPerTokenPriority; }

    public double getOutputCostPerTokenPriority() { return outputCostPerTokenPriority; }
    public void setOutputCostPerTokenPriority(double outputCostPerTokenPriority) { this.outputCostPerTokenPriority = outputCostPerTokenPriority; }

    public double getCacheReadInputTokenCostPriority() { return cacheReadInputTokenCostPriority; }
    public void setCacheReadInputTokenCostPriority(double cacheReadInputTokenCostPriority) { this.cacheReadInputTokenCostPriority = cacheReadInputTokenCostPriority; }

    public double getInputCostPerTokenAbove200kPriority() { return inputCostPerTokenAbove200kPriority; }
    public void setInputCostPerTokenAbove200kPriority(double inputCostPerTokenAbove200kPriority) { this.inputCostPerTokenAbove200kPriority = inputCostPerTokenAbove200kPriority; }

    public double getOutputCostPerTokenAbove200kPriority() { return outputCostPerTokenAbove200kPriority; }
    public void setOutputCostPerTokenAbove200kPriority(double outputCostPerTokenAbove200kPriority) { this.outputCostPerTokenAbove200kPriority = outputCostPerTokenAbove200kPriority; }

    public double getCacheReadInputTokenCostAbove200kPriority() { return cacheReadInputTokenCostAbove200kPriority; }
    public void setCacheReadInputTokenCostAbove200kPriority(double cacheReadInputTokenCostAbove200kPriority) { this.cacheReadInputTokenCostAbove200kPriority = cacheReadInputTokenCostAbove200kPriority; }

    public double getInputCostPerAudioTokenPriority() { return inputCostPerAudioTokenPriority; }
    public void setInputCostPerAudioTokenPriority(double inputCostPerAudioTokenPriority) { this.inputCostPerAudioTokenPriority = inputCostPerAudioTokenPriority; }

    public double getInputCostPerTokenAbove272kPriority() { return inputCostPerTokenAbove272kPriority; }
    public void setInputCostPerTokenAbove272kPriority(double inputCostPerTokenAbove272kPriority) { this.inputCostPerTokenAbove272kPriority = inputCostPerTokenAbove272kPriority; }

    public double getOutputCostPerTokenAbove272kPriority() { return outputCostPerTokenAbove272kPriority; }
    public void setOutputCostPerTokenAbove272kPriority(double outputCostPerTokenAbove272kPriority) { this.outputCostPerTokenAbove272kPriority = outputCostPerTokenAbove272kPriority; }

    public double getCacheReadInputTokenCostAbove272kPriority() { return cacheReadInputTokenCostAbove272kPriority; }
    public void setCacheReadInputTokenCostAbove272kPriority(double cacheReadInputTokenCostAbove272kPriority) { this.cacheReadInputTokenCostAbove272kPriority = cacheReadInputTokenCostAbove272kPriority; }

    public double getInputCostPerTokenFlex() { return inputCostPerTokenFlex; }
    public void setInputCostPerTokenFlex(double inputCostPerTokenFlex) { this.inputCostPerTokenFlex = inputCostPerTokenFlex; }

    public double getOutputCostPerTokenFlex() { return outputCostPerTokenFlex; }
    public void setOutputCostPerTokenFlex(double outputCostPerTokenFlex) { this.outputCostPerTokenFlex = outputCostPerTokenFlex; }

    public double getCacheReadInputTokenCostFlex() { return cacheReadInputTokenCostFlex; }
    public void setCacheReadInputTokenCostFlex(double cacheReadInputTokenCostFlex) { this.cacheReadInputTokenCostFlex = cacheReadInputTokenCostFlex; }

    public double getCacheReadInputTokenCost() { return cacheReadInputTokenCost; }
    public void setCacheReadInputTokenCost(double cacheReadInputTokenCost) { this.cacheReadInputTokenCost = cacheReadInputTokenCost; }

    public double getCacheCreationInputTokenCost() { return cacheCreationInputTokenCost; }
    public void setCacheCreationInputTokenCost(double cacheCreationInputTokenCost) { this.cacheCreationInputTokenCost = cacheCreationInputTokenCost; }

    public double getCacheCreationInputTokenCostAbove1hr() { return cacheCreationInputTokenCostAbove1hr; }
    public void setCacheCreationInputTokenCostAbove1hr(double cacheCreationInputTokenCostAbove1hr) { this.cacheCreationInputTokenCostAbove1hr = cacheCreationInputTokenCostAbove1hr; }

    public double getCacheReadInputTokenCostAbove200k() { return cacheReadInputTokenCostAbove200k; }
    public void setCacheReadInputTokenCostAbove200k(double cacheReadInputTokenCostAbove200k) { this.cacheReadInputTokenCostAbove200k = cacheReadInputTokenCostAbove200k; }

    public double getCacheCreationInputTokenCostAbove200k() { return cacheCreationInputTokenCostAbove200k; }
    public void setCacheCreationInputTokenCostAbove200k(double cacheCreationInputTokenCostAbove200k) { this.cacheCreationInputTokenCostAbove200k = cacheCreationInputTokenCostAbove200k; }

    public double getCacheReadInputTokenCostAbove272k() { return cacheReadInputTokenCostAbove272k; }
    public void setCacheReadInputTokenCostAbove272k(double cacheReadInputTokenCostAbove272k) { this.cacheReadInputTokenCostAbove272k = cacheReadInputTokenCostAbove272k; }

    public double getCacheReadInputTokenCostPerAudioToken() { return cacheReadInputTokenCostPerAudioToken; }
    public void setCacheReadInputTokenCostPerAudioToken(double cacheReadInputTokenCostPerAudioToken) { this.cacheReadInputTokenCostPerAudioToken = cacheReadInputTokenCostPerAudioToken; }

    public double getOutputCostPerReasoningToken() { return outputCostPerReasoningToken; }
    public void setOutputCostPerReasoningToken(double outputCostPerReasoningToken) { this.outputCostPerReasoningToken = outputCostPerReasoningToken; }

    public double getInputCostPerTokenBatches() { return inputCostPerTokenBatches; }
    public void setInputCostPerTokenBatches(double inputCostPerTokenBatches) { this.inputCostPerTokenBatches = inputCostPerTokenBatches; }

    public double getOutputCostPerTokenBatches() { return outputCostPerTokenBatches; }
    public void setOutputCostPerTokenBatches(double outputCostPerTokenBatches) { this.outputCostPerTokenBatches = outputCostPerTokenBatches; }

    public double getInputCostPerAudioToken() { return inputCostPerAudioToken; }
    public void setInputCostPerAudioToken(double inputCostPerAudioToken) { this.inputCostPerAudioToken = inputCostPerAudioToken; }

    public double getOutputCostPerAudioToken() { return outputCostPerAudioToken; }
    public void setOutputCostPerAudioToken(double outputCostPerAudioToken) { this.outputCostPerAudioToken = outputCostPerAudioToken; }

    public double getOutputCostPerImageToken() { return outputCostPerImageToken; }
    public void setOutputCostPerImageToken(double outputCostPerImageToken) { this.outputCostPerImageToken = outputCostPerImageToken; }

    public double getInputCostPerAudioPerSecond() { return inputCostPerAudioPerSecond; }
    public void setInputCostPerAudioPerSecond(double inputCostPerAudioPerSecond) { this.inputCostPerAudioPerSecond = inputCostPerAudioPerSecond; }

    public double getInputCostPerCharacter() { return inputCostPerCharacter; }
    public void setInputCostPerCharacter(double inputCostPerCharacter) { this.inputCostPerCharacter = inputCostPerCharacter; }

    public double getInputCostPerSecond() { return inputCostPerSecond; }
    public void setInputCostPerSecond(double inputCostPerSecond) { this.inputCostPerSecond = inputCostPerSecond; }

    public double getOutputCostPerSecond() { return outputCostPerSecond; }
    public void setOutputCostPerSecond(double outputCostPerSecond) { this.outputCostPerSecond = outputCostPerSecond; }

    public double getInputCostPerImage() { return inputCostPerImage; }
    public void setInputCostPerImage(double inputCostPerImage) { this.inputCostPerImage = inputCostPerImage; }

    public double getInputCostPerPixel() { return inputCostPerPixel; }
    public void setInputCostPerPixel(double inputCostPerPixel) { this.inputCostPerPixel = inputCostPerPixel; }

    public double getOutputCostPerPixel() { return outputCostPerPixel; }
    public void setOutputCostPerPixel(double outputCostPerPixel) { this.outputCostPerPixel = outputCostPerPixel; }

    public double getOutputCostPerVideoPerSecond() { return outputCostPerVideoPerSecond; }
    public void setOutputCostPerVideoPerSecond(double outputCostPerVideoPerSecond) { this.outputCostPerVideoPerSecond = outputCostPerVideoPerSecond; }

    public double getCodeInterpreterCostPerSession() { return codeInterpreterCostPerSession; }
    public void setCodeInterpreterCostPerSession(double codeInterpreterCostPerSession) { this.codeInterpreterCostPerSession = codeInterpreterCostPerSession; }

    public Map<String, Double> getSearchContextCostPerQuery() { return searchContextCostPerQuery; }
    public void setSearchContextCostPerQuery(Map<String, Double> searchContextCostPerQuery) { this.searchContextCostPerQuery = searchContextCostPerQuery; }

    public double getWebSearchCostPerRequest() { return webSearchCostPerRequest; }
    public void setWebSearchCostPerRequest(double webSearchCostPerRequest) { this.webSearchCostPerRequest = webSearchCostPerRequest; }

    public Map<String, Double> getProviderSpecificEntry() { return providerSpecificEntry; }
    public void setProviderSpecificEntry(Map<String, Double> providerSpecificEntry) { this.providerSpecificEntry = providerSpecificEntry; }

    public long getMaxInputTokens() { return maxInputTokens; }
    public void setMaxInputTokens(long maxInputTokens) { this.maxInputTokens = maxInputTokens; }

    public long getMaxTokens() { return maxTokens; }
    public void setMaxTokens(long maxTokens) { this.maxTokens = maxTokens; }
}
