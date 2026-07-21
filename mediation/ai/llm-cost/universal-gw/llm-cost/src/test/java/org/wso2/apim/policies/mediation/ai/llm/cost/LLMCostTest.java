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

import com.google.gson.Gson;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * LLMCostTest tests pricing lookup, rate resolution, and calculation math for all supported providers.
 */
public class LLMCostTest {
    private static Map<String, ModelPricing> pricingMap;
    private static final double TOLERANCE = 1e-12;

    @BeforeAll
    public static void setUp() throws Exception {
        // Load the pricing file from test resources
        pricingMap = new HashMap<>();
        try (InputStream is = LLMCostTest.class.getClassLoader().getResourceAsStream("model_prices.json")) {
            assertNotNull(is, "Could not find model_prices.json in test resources");
            byte[] bytes = is.readAllBytes();
            String content = new String(bytes, StandardCharsets.UTF_8);
            JsonObject raw = JsonParser.parseString(content).getAsJsonObject();
            Gson gson = new Gson();
            for (Map.Entry<String, JsonElement> entry : raw.entrySet()) {
                ModelPricing p = ModelPricing.fromJsonObject(entry.getValue().getAsJsonObject());
                pricingMap.put(entry.getKey(), p);
            }
        }
    }

    @Test
    public void testLookupPricingExactMatch() {
        ModelPricing p = PricingCalculator.lookupPricing(pricingMap, "gpt-4o-mini-2024-07-18");
        assertNotNull(p);
        assertEquals("openai", p.getProvider());
    }

    @Test
    public void testLookupPricingPrefixFallback() {
        ModelPricing p = PricingCalculator.lookupPricing(pricingMap, "gpt-4o-mini-2024-07-18-custom");
        assertNotNull(p);
        assertEquals("openai", p.getProvider());
    }

    @Test
    public void testLookupPricingUnknownModel() {
        ModelPricing p = PricingCalculator.lookupPricing(pricingMap, "unknown-model-12345");
        assertNull(p);
    }

    @Test
    public void testLookupPricingProviderPrefixStrip() {
        ModelPricing p = PricingCalculator.lookupPricing(pricingMap, "openai/gpt-4o-mini");
        assertNotNull(p);
        assertEquals("openai", p.getProvider());
    }

    @Test
    public void testOpenAICostCalculation() throws Exception {
        ModelPricing p = PricingCalculator.lookupPricing(pricingMap, "gpt-4o-mini-2024-07-18");
        assertNotNull(p);
        
        // Mock OpenAI Response JSON
        String responseBody = "{\n" +
                "  \"service_tier\": \"default\",\n" +
                "  \"usage\": {\n" +
                "    \"prompt_tokens\": 1000,\n" +
                "    \"completion_tokens\": 500,\n" +
                "    \"total_tokens\": 1500,\n" +
                "    \"prompt_tokens_details\": {\n" +
                "      \"cached_tokens\": 200,\n" +
                "      \"audio_tokens\": 0\n" +
                "    },\n" +
                "    \"completion_tokens_details\": {\n" +
                "      \"reasoning_tokens\": 100,\n" +
                "      \"audio_tokens\": 0\n" +
                "    }\n" +
                "  }\n" +
                "}";

        ProviderCalculator calc = PricingCalculator.selectCalculator(p.getProvider());
        assertNotNull(calc);
        assertTrue(calc instanceof OpenAICalculator);

        Usage usage = calc.normalize(responseBody, null);
        assertEquals(1000, usage.getPromptTokens());
        assertEquals(500, usage.getCompletionTokens());
        assertEquals(200, usage.getCachedReadTokens());
        assertEquals(100, usage.getReasoningTokens());

        double baseCost = PricingCalculator.genericCalculateCost(usage, p);
        double finalCost = calc.adjust(baseCost, usage, p);

        // Expected calculation:
        // regularPrompt = 1000 - 200 = 800
        // regularCompletion = 500 - 100 = 400
        // promptCost = 800 * input_cost_per_token
        // completionCost = 400 * output_cost_per_token
        // cacheReadCost = 200 * cache_read_input_token_cost
        // reasoningCost = 100 * output_cost_per_reasoning_token (or output_cost_per_token)
        double expectedPrompt = 800 * p.getInputCostPerToken();
        double expectedCompletion = 400 * p.getOutputCostPerToken();
        double expectedCache = 200 * p.getCacheReadInputTokenCost();
        double expectedReasoning = 100 * p.getOutputCostPerToken(); // outputCostPerReasoningToken is 0 in mini
        double expectedTotal = expectedPrompt + expectedCompletion + expectedCache + expectedReasoning;

        assertEquals(expectedTotal, finalCost, TOLERANCE);
    }

    @Test
    public void testAnthropicCostCalculation() throws Exception {
        ModelPricing p = PricingCalculator.lookupPricing(pricingMap, "claude-3-5-sonnet-20241022");
        assertNotNull(p);

        // Mock Anthropic Response
        String responseBody = "{\n" +
                "  \"usage\": {\n" +
                "    \"input_tokens\": 500,\n" +
                "    \"output_tokens\": 300,\n" +
                "    \"cache_creation_input_tokens\": 100,\n" +
                "    \"cache_read_input_tokens\": 200,\n" +
                "    \"inference_geo\": \"us-east\"\n" +
                "  }\n" +
                "}";

        ProviderCalculator calc = PricingCalculator.selectCalculator(p.getProvider());
        assertNotNull(calc);
        assertTrue(calc instanceof AnthropicCalculator);

        Usage usage = calc.normalize(responseBody, "{\"speed\":\"fast\"}");
        assertEquals(800, usage.getPromptTokens()); // input + creation + read
        assertEquals(300, usage.getCompletionTokens());
        assertEquals(200, usage.getCachedReadTokens());
        assertEquals(100, usage.getCacheWriteTokens());
        assertEquals("us-east", usage.getInferenceGeo());
        assertEquals("fast", usage.getSpeed());

        double baseCost = PricingCalculator.genericCalculateCost(usage, p);
        double finalCost = calc.adjust(baseCost, usage, p);

        // Expected calculations:
        // regularPrompt = 800 - 200 - 100 = 500
        // regularCompletion = 300
        // cacheReadRate = pricing.CacheReadInputTokenCost
        // cacheWrite5mRate = pricing.CacheCreationInputTokenCost
        // baseCost = 500 * input + 300 * output + 200 * readRate + 100 * writeRate
        // geoMultiplier (us-east) * speedMultiplier (fast)
        double expectedBase = 500 * p.getInputCostPerToken() + 300 * p.getOutputCostPerToken()
                + 200 * p.getCacheReadInputTokenCost() + 100 * p.getCacheCreationInputTokenCost();
        
        double multiplier = 1.0;
        if (p.getProviderSpecificEntry() != null) {
            if (p.getProviderSpecificEntry().containsKey("us-east")) {
                multiplier *= p.getProviderSpecificEntry().get("us-east");
            }
            if (p.getProviderSpecificEntry().containsKey("fast")) {
                multiplier *= p.getProviderSpecificEntry().get("fast");
            }
        }
        
        double cacheCost = 200 * p.getCacheReadInputTokenCost() + 100 * p.getCacheCreationInputTokenCost();
        double nonCacheCost = expectedBase - cacheCost;
        double expectedTotal = nonCacheCost * multiplier + cacheCost;

        assertEquals(expectedTotal, finalCost, TOLERANCE);
    }

    @Test
    public void testGeminiCostCalculation() throws Exception {
        ModelPricing p = PricingCalculator.lookupPricing(pricingMap, "gemini-1.5-flash");
        assertNotNull(p);

        String responseBody = "{\n" +
                "  \"usageMetadata\": {\n" +
                "    \"promptTokenCount\": 1000,\n" +
                "    \"candidatesTokenCount\": 500,\n" +
                "    \"totalTokenCount\": 1500,\n" +
                "    \"cachedContentTokenCount\": 300,\n" +
                "    \"promptTokensDetails\": [\n" +
                "      {\"modality\": \"AUDIO\", \"tokenCount\": 150},\n" +
                "      {\"modality\": \"TEXT\", \"tokenCount\": 850}\n" +
                "    ],\n" +
                "    \"cacheTokensDetails\": [\n" +
                "      {\"modality\": \"AUDIO\", \"tokenCount\": 50}\n" +
                "    ]\n" +
                "  },\n" +
                "  \"candidates\": [\n" +
                "    {\n" +
                "      \"groundingMetadata\": {\n" +
                "        \"webSearchQueries\": [\"query 1\", \"query 2\"]\n" +
                "      }\n" +
                "    }\n" +
                "  ]\n" +
                "}";

        ProviderCalculator calc = PricingCalculator.selectCalculator(p.getProvider());
        assertNotNull(calc);
        assertTrue(calc instanceof GeminiCalculator);

        Usage usage = calc.normalize(responseBody, null);
        assertEquals(1000, usage.getPromptTokens());
        assertEquals(500, usage.getCompletionTokens());
        assertEquals(300, usage.getCachedReadTokens());
        assertEquals(500, usage.getCompletionTokens());
        assertEquals(100, usage.getAudioInputTokens()); // total audio 150 - cached audio 50
        assertEquals(50, usage.getCachedAudioInputTokens());
        assertEquals(2, usage.getGeminiWebSearchRequests());

        double baseCost = PricingCalculator.genericCalculateCost(usage, p);
        double finalCost = calc.adjust(baseCost, usage, p);

        // expectedBase:
        // regularPrompt = 1000 - 300 - 100 = 600
        // regularCompletion = 500
        // promptCost = 600 * input
        // completionCost = 500 * output
        // cacheReadCost = (300 - 50) * cache_read + 50 * cache_read_audio
        // audioInputCost = 100 * audio_input_rate (which is same as input rate if 0)
        // grounding queries = flat 0.035 (Vertex AI provider)
        double audioInputRate = p.getInputCostPerAudioToken() > 0 ? p.getInputCostPerAudioToken() : p.getInputCostPerToken();
        double expectedBase = 600 * p.getInputCostPerToken() + 500 * p.getOutputCostPerToken()
                + 250 * p.getCacheReadInputTokenCost() + 50 * p.getCacheReadInputTokenCostPerAudioToken()
                + 100 * audioInputRate;
        
        double expectedTotal = expectedBase + 0.035;

        assertEquals(expectedTotal, finalCost, TOLERANCE);
    }

    @Test
    public void testMistralCostCalculation() throws Exception {
        ModelPricing p = PricingCalculator.lookupPricing(pricingMap, "mistral/mistral-large-latest");
        assertNotNull(p);

        String responseBody = "{\n" +
                "  \"usage\": {\n" +
                "    \"prompt_tokens\": 1000,\n" +
                "    \"completion_tokens\": 500,\n" +
                "    \"total_tokens\": 1500,\n" +
                "    \"prompt_audio_seconds\": 45\n" +
                "  }\n" +
                "}";

        ProviderCalculator calc = PricingCalculator.selectCalculator(p.getProvider());
        assertNotNull(calc);
        assertTrue(calc instanceof MistralCalculator);

        Usage usage = calc.normalize(responseBody, null);
        assertEquals(1000, usage.getPromptTokens());
        assertEquals(500, usage.getCompletionTokens());
        assertEquals(45.0, usage.getAudioInputSeconds());

        double baseCost = PricingCalculator.genericCalculateCost(usage, p);
        double finalCost = calc.adjust(baseCost, usage, p);

        double expectedTotal = 1000 * p.getInputCostPerToken() + 500 * p.getOutputCostPerToken()
                + 45.0 * p.getInputCostPerAudioPerSecond();

        assertEquals(expectedTotal, finalCost, TOLERANCE);
    }
}
