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

import org.apache.axiom.om.OMAbstractFactory;
import org.apache.axis2.Constants;
import org.apache.synapse.MessageContext;
import org.apache.synapse.commons.json.JsonUtil;
import org.apache.synapse.core.axis2.Axis2MessageContext;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Covers pricing lookup, rate resolution, per-provider normalisation, the generic cost
 * formula, and the mediator's end-to-end behaviour including its not_calculated exits.
 */
public class LLMCostTest {

    private static final double TOLERANCE = 1e-12;

    private static Map<String, ModelPricing> pricingMap;

    @BeforeAll
    public static void setUp() throws Exception {
        try (InputStream is = LLMCostTest.class.getClassLoader()
                .getResourceAsStream("model_prices.json")) {
            assertNotNull(is, "Could not find model_prices.json in test resources");
            String content = new String(is.readAllBytes(), StandardCharsets.UTF_8);
            pricingMap = PricingRegistry.parsePricingJson(content);
        }
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    private static ModelPricing require(String model) {
        ModelPricing pricing = PricingCalculator.lookupPricing(pricingMap, model);
        assertNotNull(pricing, "expected " + model + " to be present in the pricing database");
        return pricing;
    }

    private static Usage usage(long promptTokens, long completionTokens) {
        Usage usage = new Usage();
        usage.setPromptTokens(promptTokens);
        usage.setCompletionTokens(completionTokens);
        usage.setTotalTokens(promptTokens + completionTokens);
        return usage;
    }

    /**
     * Builds a message context backed by a real SOAP envelope. The envelope is required for
     * {@link JsonUtil#newJsonPayload} to attach a JSON stream to the message.
     */
    private static MessageContext newMessageContext() throws Exception {
        org.apache.axis2.context.MessageContext axis2mc = new org.apache.axis2.context.MessageContext();
        axis2mc.setEnvelope(OMAbstractFactory.getSOAP11Factory().getDefaultEnvelope());
        return new Axis2MessageContext(axis2mc, null, null);
    }

    private static org.apache.axis2.context.MessageContext axis2Of(MessageContext mc) {
        return ((Axis2MessageContext) mc).getAxis2MessageContext();
    }

    private static void setJsonPayload(MessageContext mc, String json) throws Exception {
        JsonUtil.newJsonPayload(axis2Of(mc), json, true, true);
    }

    // ==================================================================
    // Pricing lookup
    // ==================================================================

    @Nested
    @DisplayName("lookupPricing")
    class LookupPricing {

        @Test
        @DisplayName("exact key match")
        void exactMatch() {
            assertEquals("openai", require("gpt-4o-mini-2024-07-18").getProvider());
        }

        @Test
        @DisplayName("unknown suffix is stripped progressively")
        void suffixStripping() {
            assertEquals("openai", require("gpt-4o-mini-2024-07-18-custom").getProvider());
        }

        @Test
        @DisplayName("provider prefix is stripped: openai/gpt-4o-mini")
        void providerPrefixStrip() {
            assertEquals("openai", require("openai/gpt-4o-mini").getProvider());
        }

        @Test
        @DisplayName("known provider prefix is prepended for bare Mistral names")
        void providerPrefixPrepend() {
            assertEquals("mistral", require("mistral-large-latest").getProvider());
        }

        @Test
        @DisplayName("lookup is case insensitive")
        void caseInsensitive() {
            assertEquals("openai", require("GPT-4o-Mini").getProvider());
        }

        @Test
        @DisplayName("unknown model returns null")
        void unknownModel() {
            assertNull(PricingCalculator.lookupPricing(pricingMap, "unknown-model-12345"));
        }

        @Test
        @DisplayName("null inputs are tolerated")
        void nullSafety() {
            assertNull(PricingCalculator.lookupPricing(pricingMap, null));
            assertNull(PricingCalculator.lookupPricing(null, "gpt-4o-mini"));
        }

        @Test
        @DisplayName("regression: trailing hyphen keeps the most specific match")
        void trailingHyphenStripsOneLevelOnly() {
            // With split("-") Java dropped the trailing empty segment and stripped one level
            // too many, resolving "gpt-4o-mini-" to the less specific "gpt-4o" entry.
            ModelPricing withHyphen = require("gpt-4o-mini-");
            ModelPricing exact = require("gpt-4o-mini");
            assertEquals(exact.getInputCostPerToken(), withHyphen.getInputCostPerToken(), TOLERANCE);
        }
    }

    // ==================================================================
    // selectCalculator
    // ==================================================================

    @Nested
    @DisplayName("selectCalculator")
    class SelectCalculator {

        @Test
        @DisplayName("maps each supported provider to its calculator")
        void mapsProviders() {
            assertTrue(PricingCalculator.selectCalculator("openai") instanceof OpenAICalculator);
            assertTrue(PricingCalculator.selectCalculator("anthropic") instanceof AnthropicCalculator);
            assertTrue(PricingCalculator.selectCalculator("gemini") instanceof GeminiCalculator);
            assertTrue(PricingCalculator.selectCalculator("vertex_ai") instanceof GeminiCalculator);
            assertTrue(PricingCalculator.selectCalculator("vertex_ai-chat-models") instanceof GeminiCalculator);
            assertTrue(PricingCalculator.selectCalculator("mistral") instanceof MistralCalculator);
        }

        @Test
        @DisplayName("unsupported or null provider returns null")
        void unsupportedProvider() {
            assertNull(PricingCalculator.selectCalculator("cohere"));
            assertNull(PricingCalculator.selectCalculator(null));
        }

        @Test
        @DisplayName("calculators are shared singletons")
        void singletons() {
            assertSame(PricingCalculator.selectCalculator("openai"),
                    PricingCalculator.selectCalculator("openai"));
        }
    }

    // ==================================================================
    // Generic cost formula
    // ==================================================================

    @Nested
    @DisplayName("genericCalculateCost")
    class GenericCost {

        @Test
        @DisplayName("zero usage costs nothing")
        void zeroTokens() {
            ModelPricing pricing = require("gpt-4o-mini");
            assertEquals(0.0, PricingCalculator.genericCalculateCost(new Usage(), pricing), TOLERANCE);
        }

        @Test
        @DisplayName("regular token counts are clamped at zero when carve-outs exceed the total")
        void negativeRegularTokensClamped() {
            ModelPricing pricing = new ModelPricing();
            pricing.setInputCostPerToken(1e-6);
            pricing.setOutputCostPerToken(2e-6);
            pricing.setCacheReadInputTokenCost(5e-7);

            Usage usage = usage(100, 50);
            usage.setCachedReadTokens(500);   // more cached than prompt tokens
            usage.setReasoningTokens(500);    // more reasoning than completion tokens

            double cost = PricingCalculator.genericCalculateCost(usage, pricing);
            // regular prompt and completion both clamp to 0; only cache read + reasoning bill.
            double expected = 500 * 5e-7 + 500 * 2e-6;
            assertEquals(expected, cost, TOLERANCE);
        }

        @Test
        @DisplayName("selects the correct context-window tier")
        void allContextTiers() {
            ModelPricing pricing = new ModelPricing();
            pricing.setInputCostPerToken(1e-6);
            pricing.setOutputCostPerToken(2e-6);
            pricing.setInputCostPerTokenAbove128k(2e-6);
            pricing.setOutputCostPerTokenAbove128k(4e-6);
            pricing.setInputCostPerTokenAbove200k(3e-6);
            pricing.setOutputCostPerTokenAbove200k(6e-6);
            pricing.setInputCostPerTokenAbove272k(4e-6);
            pricing.setOutputCostPerTokenAbove272k(8e-6);

            long[][] cases = {
                    {50_000, 1_000}, {150_000, 1_000}, {250_000, 1_000}, {300_000, 1_000}
            };
            double[][] rates = {
                    {1e-6, 2e-6}, {2e-6, 4e-6}, {3e-6, 6e-6}, {4e-6, 8e-6}
            };

            for (int i = 0; i < cases.length; i++) {
                Usage u = usage(cases[i][0], cases[i][1]);
                double expected = cases[i][0] * rates[i][0] + cases[i][1] * rates[i][1];
                assertEquals(expected, PricingCalculator.genericCalculateCost(u, pricing), TOLERANCE,
                        "tier for prompt=" + cases[i][0]);
            }
        }

        @Test
        @DisplayName("InputTokensForTiering overrides prompt tokens for tier selection")
        void tieringUsesDedicatedField() {
            ModelPricing pricing = new ModelPricing();
            pricing.setInputCostPerToken(1e-6);
            pricing.setOutputCostPerToken(2e-6);
            pricing.setInputCostPerTokenAbove200k(3e-6);
            pricing.setOutputCostPerTokenAbove200k(6e-6);

            Usage usage = usage(150_000, 1_000);
            usage.setInputTokensForTiering(250_000); // input + cache pushes past 200k

            double expected = 150_000 * 3e-6 + 1_000 * 6e-6;
            assertEquals(expected, PricingCalculator.genericCalculateCost(usage, pricing), TOLERANCE);
        }

        @Test
        @DisplayName("priority service tier overrides the tiered rate")
        void priorityServiceTier() {
            ModelPricing pricing = new ModelPricing();
            pricing.setInputCostPerToken(1e-6);
            pricing.setOutputCostPerToken(2e-6);
            pricing.setInputCostPerTokenPriority(5e-6);
            pricing.setOutputCostPerTokenPriority(9e-6);

            Usage usage = usage(1_000, 500);
            usage.setServiceTier("priority");

            assertEquals(1_000 * 5e-6 + 500 * 9e-6,
                    PricingCalculator.genericCalculateCost(usage, pricing), TOLERANCE);
        }

        @Test
        @DisplayName("priority above 200k uses the compounded priority rate")
        void priorityAbove200k() {
            ModelPricing pricing = new ModelPricing();
            pricing.setInputCostPerToken(1e-6);
            pricing.setOutputCostPerToken(2e-6);
            pricing.setInputCostPerTokenAbove200k(3e-6);
            pricing.setOutputCostPerTokenAbove200k(6e-6);
            pricing.setInputCostPerTokenPriority(5e-6);
            pricing.setInputCostPerTokenAbove200kPriority(7e-6);
            pricing.setOutputCostPerTokenAbove200kPriority(1.4e-5);

            Usage usage = usage(250_000, 1_000);
            usage.setServiceTier("priority");

            assertEquals(250_000 * 7e-6 + 1_000 * 1.4e-5,
                    PricingCalculator.genericCalculateCost(usage, pricing), TOLERANCE);
        }

        @Test
        @DisplayName("flex and batch service tiers use their own rates")
        void flexAndBatchTiers() {
            ModelPricing pricing = new ModelPricing();
            pricing.setInputCostPerToken(1e-6);
            pricing.setOutputCostPerToken(2e-6);
            pricing.setInputCostPerTokenFlex(5e-7);
            pricing.setOutputCostPerTokenFlex(1e-6);
            pricing.setInputCostPerTokenBatches(4e-7);
            pricing.setOutputCostPerTokenBatches(8e-7);

            Usage flex = usage(1_000, 500);
            flex.setServiceTier("flex");
            assertEquals(1_000 * 5e-7 + 500 * 1e-6,
                    PricingCalculator.genericCalculateCost(flex, pricing), TOLERANCE);

            Usage batch = usage(1_000, 500);
            batch.setServiceTier("batch");
            assertEquals(1_000 * 4e-7 + 500 * 8e-7,
                    PricingCalculator.genericCalculateCost(batch, pricing), TOLERANCE);
        }

        @Test
        @DisplayName("5-minute and 1-hour cache writes bill at their own rates")
        void mixedCacheWriteTtls() {
            ModelPricing pricing = new ModelPricing();
            pricing.setOutputCostPerToken(2e-6);
            pricing.setCacheCreationInputTokenCost(6.25e-6);
            pricing.setCacheCreationInputTokenCostAbove1hr(1e-5);

            Usage usage = usage(100, 50);
            usage.setCacheWriteTokens(200);
            usage.setCacheWrite1hrTokens(1000);

            // regular prompt clamps to 0 (100 - 200 - 1000 < 0)
            double expected = 200 * 6.25e-6 + 1000 * 1e-5 + 50 * 2e-6;
            assertEquals(expected, PricingCalculator.genericCalculateCost(usage, pricing), TOLERANCE);
        }

        @Test
        @DisplayName("1-hour cache writes fall back to the standard write rate")
        void cacheWrite1hrFallsBack() {
            ModelPricing pricing = new ModelPricing();
            pricing.setCacheCreationInputTokenCost(6.25e-6);
            // no above-1hr rate defined

            Usage usage = usage(0, 0);
            usage.setCacheWrite1hrTokens(1000);

            assertEquals(1000 * 6.25e-6,
                    PricingCalculator.genericCalculateCost(usage, pricing), TOLERANCE);
        }

        @Test
        @DisplayName("reasoning tokens fall back to the output rate when unpriced")
        void reasoningFallsBackToOutputRate() {
            ModelPricing pricing = new ModelPricing();
            pricing.setOutputCostPerToken(2e-6);

            Usage usage = usage(0, 100);
            usage.setReasoningTokens(40);

            // 60 regular output + 40 reasoning, both at the output rate
            assertEquals(100 * 2e-6, PricingCalculator.genericCalculateCost(usage, pricing), TOLERANCE);
        }

        @Test
        @DisplayName("an unmapped search context size adds no search fee")
        void webSearchUnmappedContextSize() {
            ModelPricing pricing = new ModelPricing();
            pricing.setInputCostPerToken(1e-6);
            pricing.setOutputCostPerToken(2e-6);
            pricing.getSearchContextCostPerQuery().put("search_context_size_medium", 0.010);

            Usage usage = usage(100, 50);
            usage.setWebSearchRequests(3);
            usage.setSearchContextSize("xxl");

            assertEquals(100 * 1e-6 + 50 * 2e-6,
                    PricingCalculator.genericCalculateCost(usage, pricing), TOLERANCE);
        }

        @Test
        @DisplayName("per-query search cost wins over the flat web search rate")
        void searchContextPrecedenceOverFlatRate() {
            ModelPricing pricing = new ModelPricing();
            pricing.setInputCostPerToken(1e-6);
            pricing.setOutputCostPerToken(2e-6);
            pricing.setWebSearchCostPerRequest(0.10);
            pricing.getSearchContextCostPerQuery().put("search_context_size_medium", 0.01);

            Usage usage = usage(100, 50);
            usage.setWebSearchRequests(2);
            usage.setSearchContextSize("medium");

            assertEquals(100 * 1e-6 + 50 * 2e-6 + 2 * 0.01,
                    PricingCalculator.genericCalculateCost(usage, pricing), TOLERANCE);
        }

        @Test
        @DisplayName("missing search context size defaults to medium")
        void searchContextDefaultsToMedium() {
            ModelPricing pricing = new ModelPricing();
            pricing.getSearchContextCostPerQuery().put("search_context_size_medium", 0.01);

            Usage usage = usage(0, 0);
            usage.setWebSearchRequests(1);

            assertEquals(0.01, PricingCalculator.genericCalculateCost(usage, pricing), TOLERANCE);
        }

        @Test
        @DisplayName("Gemini Live tool-use tokens bill flat when a fee is defined")
        void toolUseFlatFee() {
            ModelPricing pricing = new ModelPricing();
            pricing.setInputCostPerToken(1e-6);
            pricing.setWebSearchCostPerRequest(0.035);

            Usage usage = usage(0, 0);
            usage.setToolUsePromptTokens(5_000);

            assertEquals(0.035, PricingCalculator.genericCalculateCost(usage, pricing), TOLERANCE);
        }

        @Test
        @DisplayName("Gemini Live tool-use tokens fall back to the input rate")
        void toolUseTokenFallback() {
            ModelPricing pricing = new ModelPricing();
            pricing.setInputCostPerToken(1e-6);

            Usage usage = usage(0, 0);
            usage.setToolUsePromptTokens(5_000);

            assertEquals(5_000 * 1e-6,
                    PricingCalculator.genericCalculateCost(usage, pricing), TOLERANCE);
        }

        @Test
        @DisplayName("cached audio tokens bill at the audio cache rate when defined")
        void cachedAudioSplit() {
            ModelPricing pricing = new ModelPricing();
            pricing.setCacheReadInputTokenCost(1e-7);
            pricing.setCacheReadInputTokenCostPerAudioToken(5e-7);

            Usage usage = usage(0, 0);
            usage.setCachedReadTokens(1_000);
            usage.setCachedAudioInputTokens(400);

            assertEquals(600 * 1e-7 + 400 * 5e-7,
                    PricingCalculator.genericCalculateCost(usage, pricing), TOLERANCE);
        }

        @Test
        @DisplayName("duration-billed audio adds seconds times the per-second rate")
        void audioBilledBySeconds() {
            ModelPricing pricing = new ModelPricing();
            pricing.setInputCostPerAudioPerSecond(0.002);

            Usage usage = usage(0, 0);
            usage.setAudioInputSeconds(45.0);

            assertEquals(45.0 * 0.002,
                    PricingCalculator.genericCalculateCost(usage, pricing), TOLERANCE);
        }
    }

    // ==================================================================
    // OpenAI
    // ==================================================================

    @Nested
    @DisplayName("OpenAICalculator")
    class OpenAI {

        private final ProviderCalculator calc = new OpenAICalculator();

        @Test
        @DisplayName("normalises token counts and details")
        void normalize() throws Exception {
            String body = "{\"usage\":{\"prompt_tokens\":1000,\"completion_tokens\":500,"
                    + "\"total_tokens\":1500,"
                    + "\"prompt_tokens_details\":{\"cached_tokens\":200,\"audio_tokens\":30},"
                    + "\"completion_tokens_details\":{\"reasoning_tokens\":100,\"audio_tokens\":20}}}";

            Usage usage = calc.normalize(body, null);
            assertEquals(1000, usage.getPromptTokens());
            assertEquals(500, usage.getCompletionTokens());
            assertEquals(1500, usage.getTotalTokens());
            assertEquals(200, usage.getCachedReadTokens());
            assertEquals(30, usage.getAudioInputTokens());
            assertEquals(20, usage.getAudioOutputTokens());
            assertEquals(100, usage.getReasoningTokens());
        }

        @Test
        @DisplayName("maps service_tier, treating default as standard")
        void serviceTier() throws Exception {
            assertEquals("flex", calc.normalize("{\"service_tier\":\"flex\"}", null).getServiceTier());
            assertEquals("priority", calc.normalize("{\"service_tier\":\"priority\"}", null).getServiceTier());
            assertEquals("batch", calc.normalize("{\"service_tier\":\"batch\"}", null).getServiceTier());
            assertEquals("", calc.normalize("{\"service_tier\":\"default\"}", null).getServiceTier());
            assertEquals("", calc.normalize("{\"service_tier\":\"scale\"}", null).getServiceTier());
            assertEquals("", calc.normalize("{}", null).getServiceTier());
        }

        @Test
        @DisplayName("counts one web search per completion regardless of citation count")
        void webSearchCountedOnce() throws Exception {
            String body = "{\"choices\":[{\"message\":{\"annotations\":["
                    + "{\"type\":\"url_citation\"},{\"type\":\"url_citation\"}]}}]}";
            Usage usage = calc.normalize(body, "{\"web_search_options\":{\"search_context_size\":\"high\"}}");
            assertEquals(1, usage.getWebSearchRequests());
            assertEquals("high", usage.getSearchContextSize());
        }

        @Test
        @DisplayName("no annotations means no web search")
        void noWebSearch() throws Exception {
            Usage usage = calc.normalize("{\"choices\":[{\"message\":{}}]}", null);
            assertEquals(0, usage.getWebSearchRequests());
        }

        @Test
        @DisplayName("end-to-end cost with cached and reasoning tokens")
        void costWithCacheAndReasoning() throws Exception {
            ModelPricing pricing = require("gpt-4o-mini-2024-07-18");
            String body = "{\"service_tier\":\"default\",\"usage\":{\"prompt_tokens\":1000,"
                    + "\"completion_tokens\":500,\"total_tokens\":1500,"
                    + "\"prompt_tokens_details\":{\"cached_tokens\":200,\"audio_tokens\":0},"
                    + "\"completion_tokens_details\":{\"reasoning_tokens\":100,\"audio_tokens\":0}}}";

            Usage usage = calc.normalize(body, null);
            double cost = calc.adjust(PricingCalculator.genericCalculateCost(usage, pricing), usage, pricing);

            double reasoningRate = pricing.getOutputCostPerReasoningToken() > 0
                    ? pricing.getOutputCostPerReasoningToken() : pricing.getOutputCostPerToken();
            double expected = 800 * pricing.getInputCostPerToken()
                    + 400 * pricing.getOutputCostPerToken()
                    + 200 * pricing.getCacheReadInputTokenCost()
                    + 100 * reasoningRate;
            assertEquals(expected, cost, TOLERANCE);
        }

        @Test
        @DisplayName("adjust is a pass-through")
        void adjustPassThrough() {
            ModelPricing pricing = require("gpt-4o-mini");
            assertEquals(1.234, calc.adjust(1.234, new Usage(), pricing), TOLERANCE);
        }

        @Test
        @DisplayName("malformed body throws so the mediator can report not_calculated")
        void malformedBody() {
            org.junit.jupiter.api.Assertions.assertThrows(Exception.class,
                    () -> calc.normalize("not json", null));
        }
    }

    // ==================================================================
    // Anthropic
    // ==================================================================

    @Nested
    @DisplayName("AnthropicCalculator")
    class Anthropic {

        private final ProviderCalculator calc = new AnthropicCalculator();

        @Test
        @DisplayName("prompt tokens include cache reads and writes")
        void normalize() throws Exception {
            String body = "{\"usage\":{\"input_tokens\":500,\"output_tokens\":300,"
                    + "\"cache_creation_input_tokens\":100,\"cache_read_input_tokens\":200,"
                    + "\"inference_geo\":\"us-east\"}}";

            Usage usage = calc.normalize(body, "{\"speed\":\"fast\"}");
            assertEquals(800, usage.getPromptTokens());
            assertEquals(300, usage.getCompletionTokens());
            assertEquals(800, usage.getTotalTokens() + 0);  // input + output = 800
            assertEquals(200, usage.getCachedReadTokens());
            assertEquals(100, usage.getCacheWriteTokens());
            assertEquals("us-east", usage.getInferenceGeo());
            assertEquals("fast", usage.getSpeed());
        }

        @Test
        @DisplayName("InputTokensForTiering is input + cache creation + cache read")
        void inputTokensForTiering() throws Exception {
            String body = "{\"usage\":{\"input_tokens\":150000,\"output_tokens\":5000,"
                    + "\"cache_creation_input_tokens\":20000,\"cache_read_input_tokens\":80000}}";
            assertEquals(250_000, calc.normalize(body, null).getInputTokensForTiering());
        }

        @Test
        @DisplayName("cache_creation splits writes by TTL")
        void cacheWriteTtlSplit() throws Exception {
            String body = "{\"usage\":{\"input_tokens\":100,\"output_tokens\":50,"
                    + "\"cache_creation_input_tokens\":1200,"
                    + "\"cache_creation\":{\"ephemeral_5m_input_tokens\":200,"
                    + "\"ephemeral_1h_input_tokens\":1000}}}";

            Usage usage = calc.normalize(body, null);
            assertEquals(200, usage.getCacheWriteTokens());
            assertEquals(1000, usage.getCacheWrite1hrTokens());
        }

        @Test
        @DisplayName("without a TTL breakdown all writes count as 5-minute")
        void cacheWriteFallback() throws Exception {
            String body = "{\"usage\":{\"input_tokens\":100,\"output_tokens\":50,"
                    + "\"cache_creation_input_tokens\":300}}";

            Usage usage = calc.normalize(body, null);
            assertEquals(300, usage.getCacheWriteTokens());
            assertEquals(0, usage.getCacheWrite1hrTokens());
        }

        @Test
        @DisplayName("missing speed in the request leaves it empty")
        void speedMissing() throws Exception {
            assertEquals("", calc.normalize("{\"usage\":{\"input_tokens\":10}}", "{}").getSpeed());
            assertEquals("", calc.normalize("{\"usage\":{\"input_tokens\":10}}", null).getSpeed());
        }

        @Test
        @DisplayName("reads server_tool_use web search requests")
        void webSearchRequests() throws Exception {
            String body = "{\"usage\":{\"input_tokens\":10,\"output_tokens\":5,"
                    + "\"server_tool_use\":{\"web_search_requests\":3}}}";
            assertEquals(3, calc.normalize(body, null).getWebSearchRequests());
        }

        @Test
        @DisplayName("REGRESSION: a present-but-zero field must not mask the message envelope")
        void zeroDoesNotMaskEnvelope() throws Exception {
            // Newer Anthropic message_delta events carry a full usage block with explicit
            // zeros. Falling back only on an ABSENT key billed the whole input side as free.
            String body = "{\"message\":{\"model\":\"claude-3-5-haiku-20241022\","
                    + "\"usage\":{\"input_tokens\":10,\"output_tokens\":0,"
                    + "\"cache_read_input_tokens\":500,\"cache_creation_input_tokens\":40}},"
                    + "\"usage\":{\"input_tokens\":0,\"output_tokens\":5,"
                    + "\"cache_read_input_tokens\":0,\"cache_creation_input_tokens\":0}}";

            Usage usage = calc.normalize(body, null);
            assertEquals(550, usage.getPromptTokens(), "10 input + 40 cache write + 500 cache read");
            assertEquals(5, usage.getCompletionTokens(), "non-zero top-level value must win");
            assertEquals(500, usage.getCachedReadTokens());
            assertEquals(40, usage.getCacheWriteTokens());
        }

        @Test
        @DisplayName("geo and speed multipliers compound, cache cost is carved out")
        void adjustGeoAndSpeed() {
            ModelPricing pricing = new ModelPricing();
            pricing.setInputCostPerToken(1e-6);
            pricing.setOutputCostPerToken(2e-6);
            pricing.setCacheReadInputTokenCost(1e-7);
            pricing.getProviderSpecificEntry().put("us-east", 1.1);
            pricing.getProviderSpecificEntry().put("fast", 2.0);

            Usage usage = usage(1_000, 500);
            usage.setCachedReadTokens(400);
            usage.setInferenceGeo("us-east");
            usage.setSpeed("fast");

            double base = PricingCalculator.genericCalculateCost(usage, pricing);
            double cacheCost = 400 * 1e-7;
            double expected = (base - cacheCost) * (1.1 * 2.0) + cacheCost;

            assertEquals(expected, calc.adjust(base, usage, pricing), TOLERANCE);
        }

        @Test
        @DisplayName("global and not_available geo do not trigger a multiplier")
        void globalGeoNoMultiplier() {
            ModelPricing pricing = new ModelPricing();
            pricing.getProviderSpecificEntry().put("global", 5.0);

            for (String geo : new String[] {"global", "not_available", ""}) {
                Usage usage = usage(100, 50);
                usage.setInferenceGeo(geo);
                assertEquals(1.0, calc.adjust(1.0, usage, pricing), TOLERANCE, "geo=" + geo);
            }
        }

        @Test
        @DisplayName("a geo with no matching multiplier entry leaves the cost unchanged")
        void unknownGeoNoMultiplier() {
            ModelPricing pricing = new ModelPricing();
            pricing.getProviderSpecificEntry().put("eu-west", 1.5);

            Usage usage = usage(100, 50);
            usage.setInferenceGeo("ap-south");
            assertEquals(1.0, calc.adjust(1.0, usage, pricing), TOLERANCE);
        }

        @Test
        @DisplayName("no provider_specific_entry means no adjustment")
        void noProviderSpecificEntry() {
            ModelPricing pricing = new ModelPricing();
            Usage usage = usage(100, 50);
            usage.setInferenceGeo("us-east");
            usage.setSpeed("fast");
            assertEquals(2.5, calc.adjust(2.5, usage, pricing), TOLERANCE);
        }

        @Test
        @DisplayName("web search fee is excluded from the geo/speed multiplier")
        void webSearchCarvedOut() {
            ModelPricing pricing = new ModelPricing();
            pricing.setInputCostPerToken(1e-6);
            pricing.setOutputCostPerToken(2e-6);
            pricing.getSearchContextCostPerQuery().put("search_context_size_medium", 0.01);
            pricing.getProviderSpecificEntry().put("fast", 2.0);

            Usage usage = usage(1_000, 500);
            usage.setWebSearchRequests(2);
            usage.setSearchContextSize("medium");
            usage.setSpeed("fast");

            double base = PricingCalculator.genericCalculateCost(usage, pricing);
            double searchCost = 2 * 0.01;
            double expected = (base - searchCost) * 2.0 + searchCost;

            assertEquals(expected, calc.adjust(base, usage, pricing), TOLERANCE);
        }

        @Test
        @DisplayName("long-context tiering uses cache-inclusive input tokens")
        void longContextTiering() {
            ModelPricing pricing = new ModelPricing();
            pricing.setInputCostPerToken(3e-6);
            pricing.setOutputCostPerToken(1.5e-5);
            pricing.setCacheReadInputTokenCost(3e-7);
            pricing.setInputCostPerTokenAbove200k(6e-6);
            pricing.setOutputCostPerTokenAbove200k(2.25e-5);
            pricing.setCacheReadInputTokenCostAbove200k(6e-7);

            Usage usage = usage(150_000, 5_000);
            usage.setCachedReadTokens(100_000);
            usage.setInputTokensForTiering(250_000);

            double expected = 50_000 * 6e-6 + 100_000 * 6e-7 + 5_000 * 2.25e-5;
            assertEquals(expected, PricingCalculator.genericCalculateCost(usage, pricing), TOLERANCE);
        }
    }

    // ==================================================================
    // Gemini
    // ==================================================================

    @Nested
    @DisplayName("GeminiCalculator")
    class Gemini {

        private final ProviderCalculator calc = new GeminiCalculator();

        @Test
        @DisplayName("normalises usageMetadata")
        void normalize() throws Exception {
            String body = "{\"usageMetadata\":{\"promptTokenCount\":1000,"
                    + "\"candidatesTokenCount\":500,\"totalTokenCount\":1500,"
                    + "\"cachedContentTokenCount\":300}}";

            Usage usage = calc.normalize(body, null);
            assertEquals(1000, usage.getPromptTokens());
            assertEquals(500, usage.getCompletionTokens());
            assertEquals(1500, usage.getTotalTokens());
            assertEquals(300, usage.getCachedReadTokens());
        }

        @Test
        @DisplayName("exclusive thinking tokens are added to the completion count")
        void thinkingExclusive() throws Exception {
            // prompt(100) + candidates(100) != total(250) -> thoughts are a separate bucket
            String body = "{\"usageMetadata\":{\"promptTokenCount\":100,"
                    + "\"candidatesTokenCount\":100,\"totalTokenCount\":250,"
                    + "\"thoughtsTokenCount\":50}}";

            Usage usage = calc.normalize(body, null);
            assertEquals(150, usage.getCompletionTokens());
            assertEquals(50, usage.getReasoningTokens());
        }

        @Test
        @DisplayName("inclusive thinking tokens are not double counted")
        void thinkingInclusive() throws Exception {
            // prompt(100) + candidates(150) == total(250) -> thoughts already included
            String body = "{\"usageMetadata\":{\"promptTokenCount\":100,"
                    + "\"candidatesTokenCount\":150,\"totalTokenCount\":250,"
                    + "\"thoughtsTokenCount\":50}}";

            Usage usage = calc.normalize(body, null);
            assertEquals(150, usage.getCompletionTokens());
            assertEquals(50, usage.getReasoningTokens());
        }

        @Test
        @DisplayName("cached modality tokens are subtracted from prompt audio")
        void audioInputMinusCached() throws Exception {
            String body = "{\"usageMetadata\":{\"promptTokenCount\":1000,"
                    + "\"promptTokensDetails\":[{\"modality\":\"AUDIO\",\"tokenCount\":150},"
                    + "{\"modality\":\"TEXT\",\"tokenCount\":850}],"
                    + "\"cacheTokensDetails\":[{\"modality\":\"AUDIO\",\"tokenCount\":50}]}}";

            Usage usage = calc.normalize(body, null);
            assertEquals(100, usage.getAudioInputTokens());
            assertEquals(50, usage.getCachedAudioInputTokens());
        }

        @Test
        @DisplayName("output audio and image modality tokens are read")
        void outputModalities() throws Exception {
            String body = "{\"usageMetadata\":{\"candidatesTokenCount\":500,"
                    + "\"candidatesTokensDetails\":[{\"modality\":\"AUDIO\",\"tokenCount\":300},"
                    + "{\"modality\":\"IMAGE\",\"tokenCount\":120}]}}";

            Usage usage = calc.normalize(body, null);
            assertEquals(300, usage.getAudioOutputTokens());
            assertEquals(120, usage.getImageOutputTokens());
        }

        @Test
        @DisplayName("responseTokenCount overrides candidatesTokenCount for Gemini Live")
        void responseTokenCountOverrides() throws Exception {
            String body = "{\"usageMetadata\":{\"candidatesTokenCount\":100,"
                    + "\"responseTokenCount\":250}}";
            assertEquals(250, calc.normalize(body, null).getCompletionTokens());
        }

        @Test
        @DisplayName("REGRESSION: a present-but-zero responseTokensDetails entry wins")
        void responseTokensDetailsZeroOverrides() throws Exception {
            String body = "{\"usageMetadata\":{\"candidatesTokenCount\":500,"
                    + "\"candidatesTokensDetails\":[{\"modality\":\"AUDIO\",\"tokenCount\":300}],"
                    + "\"responseTokensDetails\":[{\"modality\":\"AUDIO\",\"tokenCount\":0}]}}";

            // Guarding the override with "> 0" left the stale 300 in place.
            assertEquals(0, calc.normalize(body, null).getAudioOutputTokens());
        }

        @Test
        @DisplayName("REGRESSION: a duplicated modality resolves to the last entry")
        void duplicateModalityLastWins() throws Exception {
            String body = "{\"usageMetadata\":{\"promptTokenCount\":100,"
                    + "\"promptTokensDetails\":[{\"modality\":\"AUDIO\",\"tokenCount\":10},"
                    + "{\"modality\":\"AUDIO\",\"tokenCount\":40}]}}";

            assertEquals(40, calc.normalize(body, null).getAudioInputTokens());
        }

        @Test
        @DisplayName("trafficType maps to a service tier")
        void trafficType() throws Exception {
            assertEquals("priority", calc.normalize(
                    "{\"usageMetadata\":{\"trafficType\":\"ON_DEMAND_PRIORITY\"}}", null).getServiceTier());
            assertEquals("flex", calc.normalize(
                    "{\"usageMetadata\":{\"trafficType\":\"FLEX\"}}", null).getServiceTier());
            assertEquals("flex", calc.normalize(
                    "{\"usageMetadata\":{\"trafficType\":\"BATCH\"}}", null).getServiceTier());
            assertEquals("", calc.normalize(
                    "{\"usageMetadata\":{\"trafficType\":\"ON_DEMAND\"}}", null).getServiceTier());
        }

        @Test
        @DisplayName("grounding queries are counted across candidates")
        void groundingQueryCount() throws Exception {
            String body = "{\"candidates\":[{\"groundingMetadata\":{"
                    + "\"webSearchQueries\":[\"q1\",\"q2\"]}},"
                    + "{\"groundingMetadata\":{\"webSearchQueries\":[\"q3\"]}}]}";
            assertEquals(3, calc.normalize(body, null).getGeminiWebSearchRequests());
        }

        @Test
        @DisplayName("Google AI Studio bills grounding per query")
        void groundingGoogleAi() {
            ModelPricing pricing = new ModelPricing();
            pricing.setProvider("gemini");

            Usage usage = usage(0, 0);
            usage.setGeminiWebSearchRequests(3);

            assertEquals(3 * 0.035, calc.adjust(0.0, usage, pricing), TOLERANCE);
        }

        @Test
        @DisplayName("Vertex AI bills grounding as a flat fee")
        void groundingVertexAi() {
            ModelPricing pricing = new ModelPricing();
            pricing.setProvider("vertex_ai-chat-models");

            Usage usage = usage(0, 0);
            usage.setGeminiWebSearchRequests(3);

            assertEquals(0.035, calc.adjust(0.0, usage, pricing), TOLERANCE);
        }

        @Test
        @DisplayName("no grounding queries means no grounding fee")
        void groundingNone() {
            ModelPricing pricing = new ModelPricing();
            pricing.setProvider("gemini");
            assertEquals(1.5, calc.adjust(1.5, usage(0, 0), pricing), TOLERANCE);
        }

        @Test
        @DisplayName("tool use prompt tokens are read")
        void toolUsePromptTokens() throws Exception {
            String body = "{\"usageMetadata\":{\"toolUsePromptTokenCount\":1234}}";
            assertEquals(1234, calc.normalize(body, null).getToolUsePromptTokens());
        }

        @Test
        @DisplayName("a response with no usageMetadata normalises to zero usage")
        void missingUsageMetadata() throws Exception {
            Usage usage = calc.normalize("{\"modelVersion\":\"gemini-2.5-flash\"}", null);
            assertEquals(0, usage.getPromptTokens());
            assertEquals(0, usage.getCompletionTokens());
        }
    }

    // ==================================================================
    // Mistral
    // ==================================================================

    @Nested
    @DisplayName("MistralCalculator")
    class Mistral {

        private final ProviderCalculator calc = new MistralCalculator();

        @Test
        @DisplayName("normalises OpenAI-compatible usage fields")
        void normalize() throws Exception {
            String body = "{\"usage\":{\"prompt_tokens\":1000,\"completion_tokens\":500,"
                    + "\"total_tokens\":1500}}";

            Usage usage = calc.normalize(body, null);
            assertEquals(1000, usage.getPromptTokens());
            assertEquals(500, usage.getCompletionTokens());
            assertEquals(1500, usage.getTotalTokens());
            assertEquals(0.0, usage.getAudioInputSeconds(), TOLERANCE);
        }

        @Test
        @DisplayName("reads prompt_audio_seconds for Voxtral models")
        void audioSeconds() throws Exception {
            String body = "{\"usage\":{\"prompt_tokens\":1000,\"completion_tokens\":500,"
                    + "\"total_tokens\":1500,\"prompt_audio_seconds\":45}}";
            assertEquals(45.0, calc.normalize(body, null).getAudioInputSeconds(), TOLERANCE);
        }

        @Test
        @DisplayName("end-to-end cost including duration-billed audio")
        void costWithAudio() throws Exception {
            ModelPricing pricing = require("mistral/mistral-large-latest");
            String body = "{\"usage\":{\"prompt_tokens\":1000,\"completion_tokens\":500,"
                    + "\"total_tokens\":1500,\"prompt_audio_seconds\":45}}";

            Usage usage = calc.normalize(body, null);
            double cost = calc.adjust(PricingCalculator.genericCalculateCost(usage, pricing), usage, pricing);

            double expected = 1000 * pricing.getInputCostPerToken()
                    + 500 * pricing.getOutputCostPerToken()
                    + 45.0 * pricing.getInputCostPerAudioPerSecond();
            assertEquals(expected, cost, TOLERANCE);
        }
    }

    // ==================================================================
    // PricingRegistry
    // ==================================================================

    @Nested
    @DisplayName("PricingRegistry")
    class Registry {

        /**
         * Guards the packaged pricing database.
         *
         * <p>The classpath-based tests below cannot detect a missing
         * {@code src/main/resources/model_prices.json}, because the identically named test
         * resource satisfies the lookup and the suite stays green while the shipped JAR
         * contains no pricing data at all. This asserts the main resource directly on disk.</p>
         */
        @Test
        @DisplayName("the bundled pricing resource is present in src/main/resources")
        void bundledResourceIsPackaged() throws Exception {
            java.nio.file.Path bundled = java.nio.file.Paths.get(
                    "src", "main", "resources", PricingRegistry.DEFAULT_PRICING_RESOURCE);
            assertTrue(java.nio.file.Files.exists(bundled),
                    "Missing " + bundled.toAbsolutePath() + ". This file is the pricing fallback "
                            + "shipped inside the JAR; without it the policy reports "
                            + "not_calculated for every request unless a URL or file is configured.");

            String content = new String(java.nio.file.Files.readAllBytes(bundled),
                    StandardCharsets.UTF_8);
            Map<String, ModelPricing> parsed = PricingRegistry.parsePricingJson(content);
            assertFalse(parsed.isEmpty(), "bundled pricing resource parsed to zero entries");
        }

        @Test
        @DisplayName("falls back to the bundled classpath resource")
        void bundledFallback() {
            PricingRegistry registry = PricingRegistry.acquire(null, null);
            try {
                assertTrue(registry.isLoaded());
                assertFalse(registry.getPricing().isEmpty());
            } finally {
                registry.release();
            }
        }

        @Test
        @DisplayName("an unreachable URL falls back to the bundled resource")
        void urlFallback() {
            PricingRegistry registry = PricingRegistry.acquire(
                    "http://invalid-hostname-12345.example.com/model_prices.json", null);
            try {
                assertTrue(registry.isLoaded(), "should still load from the bundled resource");
            } finally {
                registry.release();
            }
        }

        @Test
        @DisplayName("registries are shared between mediators with the same source")
        void sharedBetweenInstances() {
            PricingRegistry first = PricingRegistry.acquire(null, null);
            PricingRegistry second = PricingRegistry.acquire(null, null);
            try {
                assertSame(first, second, "same source must yield one shared registry");
            } finally {
                first.release();
                second.release();
            }
        }

        @Test
        @DisplayName("invalid pricing JSON is rejected")
        void invalidJson() {
            org.junit.jupiter.api.Assertions.assertThrows(Exception.class,
                    () -> PricingRegistry.parsePricingJson("{}"));
            org.junit.jupiter.api.Assertions.assertThrows(Exception.class,
                    () -> PricingRegistry.parsePricingJson("not json"));
        }

        @Test
        @DisplayName("malformed individual entries are skipped, not fatal")
        void skipsInvalidEntries() throws Exception {
            String json = "{\"good\":{\"provider\":\"openai\",\"input_cost_per_token\":1e-6},"
                    + "\"bad\":\"not-an-object\"}";
            Map<String, ModelPricing> parsed = PricingRegistry.parsePricingJson(json);
            assertEquals(1, parsed.size());
            assertEquals("openai", parsed.get("good").getProvider());
        }
    }

    // ==================================================================
    // Mediator end-to-end
    // ==================================================================

    @Nested
    @DisplayName("LLMCost mediator")
    class Mediator {

        private LLMCost newMediator() {
            LLMCost mediator = new LLMCost();
            mediator.init(null);
            return mediator;
        }

        @Test
        @DisplayName("prices a buffered OpenAI response")
        void calculatesCost() throws Exception {
            LLMCost mediator = newMediator();
            try {
                MessageContext mc = newMessageContext();
                mc.setResponse(true);
                setJsonPayload(mc, "{\"model\":\"gpt-4o-mini\",\"usage\":"
                        + "{\"prompt_tokens\":100,\"completion_tokens\":50}}");

                assertTrue(mediator.mediate(mc));
                assertEquals(LLMCost.STATUS_CALCULATED, mc.getProperty(LLMCost.COST_STATUS_PROPERTY));

                ModelPricing pricing = require("gpt-4o-mini");
                double expected = 100 * pricing.getInputCostPerToken()
                        + 50 * pricing.getOutputCostPerToken();
                assertEquals(expected,
                        Double.parseDouble((String) mc.getProperty(LLMCost.COST_PROPERTY)), 1e-10);
            } finally {
                mediator.destroy();
            }
        }

        @Test
        @DisplayName("the request flow buffers the payload for the response flow")
        void requestFlowBuffersPayload() throws Exception {
            LLMCost mediator = newMediator();
            try {
                MessageContext mc = newMessageContext();
                setJsonPayload(mc, "{\"model\":\"gpt-4o-mini\",\"messages\":[]}");

                assertTrue(mediator.mediate(mc));
                assertNotNull(mc.getProperty(LLMCost.REQUEST_PAYLOAD_KEY));
            } finally {
                mediator.destroy();
            }
        }

        @Test
        @DisplayName("falls back to the request body for the model name")
        void modelNameFromRequestBody() throws Exception {
            LLMCost mediator = newMediator();
            try {
                MessageContext mc = newMessageContext();
                mc.setProperty(LLMCost.REQUEST_PAYLOAD_KEY, "{\"model\":\"gpt-4o-mini\"}");
                mc.setResponse(true);
                setJsonPayload(mc, "{\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":50}}");

                assertTrue(mediator.mediate(mc));
                assertEquals(LLMCost.STATUS_CALCULATED, mc.getProperty(LLMCost.COST_STATUS_PROPERTY));
            } finally {
                mediator.destroy();
            }
        }

        @Test
        @DisplayName("falls back to the /models/ path segment for the model name")
        void modelNameFromRequestPath() throws Exception {
            LLMCost mediator = newMediator();
            try {
                MessageContext mc = newMessageContext();
                mc.setProperty(LLMCost.REQUEST_PATH_KEY,
                        "/v1beta/models/gemini-2.5-flash:generateContent");
                mc.setResponse(true);
                setJsonPayload(mc, "{\"usageMetadata\":{\"promptTokenCount\":100,"
                        + "\"candidatesTokenCount\":50,\"totalTokenCount\":150}}");

                assertTrue(mediator.mediate(mc));
                assertEquals(LLMCost.STATUS_CALCULATED, mc.getProperty(LLMCost.COST_STATUS_PROPERTY));
            } finally {
                mediator.destroy();
            }
        }

        @Test
        @DisplayName("a streaming content type reports not_calculated")
        void streamingIsNotCalculated() throws Exception {
            LLMCost mediator = newMediator();
            try {
                MessageContext mc = newMessageContext();
                mc.setResponse(true);
                axis2Of(mc).setProperty(Constants.Configuration.CONTENT_TYPE, "text/event-stream");
                setJsonPayload(mc, "{\"model\":\"gpt-4o-mini\",\"usage\":"
                        + "{\"prompt_tokens\":100,\"completion_tokens\":50}}");

                assertTrue(mediator.mediate(mc));
                assertEquals(LLMCost.STATUS_NOT_CALCULATED,
                        mc.getProperty(LLMCost.COST_STATUS_PROPERTY));
                assertEquals("0.0000000000", mc.getProperty(LLMCost.COST_PROPERTY));
            } finally {
                mediator.destroy();
            }
        }

        @Test
        @DisplayName("a buffered SSE body reports not_calculated")
        void sseBodyIsNotCalculated() throws Exception {
            LLMCost mediator = newMediator();
            try {
                MessageContext mc = newMessageContext();
                mc.setResponse(true);
                setJsonPayload(mc, "data: {\"model\":\"gpt-4o-mini\"}\ndata: [DONE]\n");

                assertTrue(mediator.mediate(mc));
                assertEquals(LLMCost.STATUS_NOT_CALCULATED,
                        mc.getProperty(LLMCost.COST_STATUS_PROPERTY));
            } finally {
                mediator.destroy();
            }
        }

        @Test
        @DisplayName("an absent payload reports not_calculated")
        void emptyPayload() throws Exception {
            LLMCost mediator = newMediator();
            try {
                MessageContext mc = newMessageContext();
                mc.setResponse(true);

                assertTrue(mediator.mediate(mc));
                assertEquals(LLMCost.STATUS_NOT_CALCULATED,
                        mc.getProperty(LLMCost.COST_STATUS_PROPERTY));
            } finally {
                mediator.destroy();
            }
        }

        @Test
        @DisplayName("an unparsable body reports not_calculated")
        void unparsableBody() throws Exception {
            LLMCost mediator = newMediator();
            try {
                MessageContext mc = newMessageContext();
                mc.setResponse(true);
                setJsonPayload(mc, "[1,2,3]");

                assertTrue(mediator.mediate(mc));
                assertEquals(LLMCost.STATUS_NOT_CALCULATED,
                        mc.getProperty(LLMCost.COST_STATUS_PROPERTY));
            } finally {
                mediator.destroy();
            }
        }

        @Test
        @DisplayName("no model name reports not_calculated")
        void noModelName() throws Exception {
            LLMCost mediator = newMediator();
            try {
                MessageContext mc = newMessageContext();
                mc.setResponse(true);
                setJsonPayload(mc, "{\"usage\":{\"prompt_tokens\":100}}");

                assertTrue(mediator.mediate(mc));
                assertEquals(LLMCost.STATUS_NOT_CALCULATED,
                        mc.getProperty(LLMCost.COST_STATUS_PROPERTY));
            } finally {
                mediator.destroy();
            }
        }

        @Test
        @DisplayName("an unpriced model reports not_calculated")
        void unknownModel() throws Exception {
            LLMCost mediator = newMediator();
            try {
                MessageContext mc = newMessageContext();
                mc.setResponse(true);
                setJsonPayload(mc, "{\"model\":\"totally-made-up-model-xyz\","
                        + "\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":50}}");

                assertTrue(mediator.mediate(mc));
                assertEquals(LLMCost.STATUS_NOT_CALCULATED,
                        mc.getProperty(LLMCost.COST_STATUS_PROPERTY));
            } finally {
                mediator.destroy();
            }
        }

        @Test
        @DisplayName("cost is formatted to 10 decimal places")
        void costFormatting() throws Exception {
            LLMCost mediator = newMediator();
            try {
                MessageContext mc = newMessageContext();
                mc.setResponse(true);
                setJsonPayload(mc, "{\"model\":\"gpt-4o-mini\",\"usage\":"
                        + "{\"prompt_tokens\":100,\"completion_tokens\":50}}");
                mediator.mediate(mc);

                String cost = (String) mc.getProperty(LLMCost.COST_PROPERTY);
                assertEquals(10, cost.length() - cost.indexOf('.') - 1,
                        "expected 10 decimal places, got: " + cost);
            } finally {
                mediator.destroy();
            }
        }

        @Test
        @DisplayName("cost headers are NOT exposed by default")
        void headersHiddenByDefault() throws Exception {
            LLMCost mediator = newMediator();
            try {
                MessageContext mc = newMessageContext();
                mc.setResponse(true);
                setJsonPayload(mc, "{\"model\":\"gpt-4o-mini\",\"usage\":"
                        + "{\"prompt_tokens\":100,\"completion_tokens\":50}}");
                mediator.mediate(mc);

                assertFalse(mediator.isExposeCostHeaders());
                Object headers = axis2Of(mc).getProperty(
                        org.apache.axis2.context.MessageContext.TRANSPORT_HEADERS);
                if (headers instanceof Map) {
                    assertFalse(((Map<?, ?>) headers).containsKey(LLMCost.COST_PROPERTY),
                            "cost must not leak to the consumer unless explicitly enabled");
                }
                // The property is still published for downstream policies.
                assertNotNull(mc.getProperty(LLMCost.COST_PROPERTY));
            } finally {
                mediator.destroy();
            }
        }

        @Test
        @DisplayName("cost headers are exposed when explicitly enabled")
        void headersExposedWhenEnabled() throws Exception {
            LLMCost mediator = new LLMCost();
            mediator.setExposeCostHeaders(true);
            mediator.init(null);
            try {
                MessageContext mc = newMessageContext();
                mc.setResponse(true);
                setJsonPayload(mc, "{\"model\":\"gpt-4o-mini\",\"usage\":"
                        + "{\"prompt_tokens\":100,\"completion_tokens\":50}}");
                mediator.mediate(mc);

                Object headers = axis2Of(mc).getProperty(
                        org.apache.axis2.context.MessageContext.TRANSPORT_HEADERS);
                assertTrue(headers instanceof Map);
                Map<?, ?> headerMap = (Map<?, ?>) headers;
                assertEquals(mc.getProperty(LLMCost.COST_PROPERTY),
                        headerMap.get(LLMCost.COST_PROPERTY));
                assertEquals(LLMCost.STATUS_CALCULATED,
                        headerMap.get(LLMCost.COST_STATUS_PROPERTY));
            } finally {
                mediator.destroy();
            }
        }

        @Test
        @DisplayName("mediate works even when init was never called")
        void lazyInitialisation() throws Exception {
            LLMCost mediator = new LLMCost();  // no init()
            try {
                MessageContext mc = newMessageContext();
                mc.setResponse(true);
                setJsonPayload(mc, "{\"model\":\"gpt-4o-mini\",\"usage\":"
                        + "{\"prompt_tokens\":100,\"completion_tokens\":50}}");

                assertTrue(mediator.mediate(mc));
                assertEquals(LLMCost.STATUS_CALCULATED, mc.getProperty(LLMCost.COST_STATUS_PROPERTY));
            } finally {
                mediator.destroy();
            }
        }

        @Test
        @DisplayName("mediator is content aware")
        void contentAware() {
            assertTrue(new LLMCost().isContentAware());
        }
    }
}
