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

import java.util.Locale;
import java.util.Map;

/**
 * PricingCalculator contains the core lookup, rate resolution, and calculation formulas.
 */
public class PricingCalculator {
    private static final String[] KNOWN_PROVIDER_PREFIXES = {
            "mistral/",
            "vertex_ai/"
    };

    // Provider calculators are stateless, so a single shared instance per provider is
    // reused across all requests instead of allocating one per response.
    private static final ProviderCalculator OPENAI_CALCULATOR = new OpenAICalculator();
    private static final ProviderCalculator ANTHROPIC_CALCULATOR = new AnthropicCalculator();
    private static final ProviderCalculator GEMINI_CALCULATOR = new GeminiCalculator();
    private static final ProviderCalculator MISTRAL_CALCULATOR = new MistralCalculator();

    private PricingCalculator() {
        // Utility class; not meant to be instantiated.
    }

    /**
     * selectCalculator returns the appropriate provider calculator.
     */
    public static ProviderCalculator selectCalculator(String provider) {
        if (provider == null) {
            return null;
        }
        switch (provider.toLowerCase(Locale.US)) {
            case "openai":
                return OPENAI_CALCULATOR;
            case "anthropic":
                return ANTHROPIC_CALCULATOR;
            case "gemini":
            case "vertex_ai":
            case "vertex_ai-language-models":
            case "vertex_ai-chat-models":
            case "vertex_ai-code-chat-models":
            case "vertex_ai-vision-models":
            case "vertex_ai-embedding-models":
                return GEMINI_CALCULATOR;
            case "mistral":
                return MISTRAL_CALCULATOR;
            default:
                return null;
        }
    }

    /**
     * lookupPricing finds the ModelPricing entry for a given model name.
     */
    public static ModelPricing lookupPricing(Map<String, ModelPricing> pricingMap, String modelName) {
        if (pricingMap == null || modelName == null) {
            return null;
        }
        String normalizedModelName = modelName.toLowerCase(Locale.US);

        // 1. Exact match (with progressive suffix stripping)
        ModelPricing pricing = tryMatch(pricingMap, normalizedModelName);
        if (pricing != null) {
            return pricing;
        }

        // 2. Strip provider-prefix duplicates (e.g. "openai/gpt-4o" -> "gpt-4o")
        int idx = normalizedModelName.indexOf('/');
        if (idx != -1) {
            String bare = normalizedModelName.substring(idx + 1);
            pricing = tryMatch(pricingMap, bare);
            if (pricing != null) {
                return pricing;
            }
        }

        // 3. Try prepending known provider prefixes
        if (!normalizedModelName.contains("/")) {
            for (String prefix : KNOWN_PROVIDER_PREFIXES) {
                pricing = tryMatch(pricingMap, prefix + normalizedModelName);
                if (pricing != null) {
                    return pricing;
                }
            }
        }

        return null;
    }

    private static ModelPricing tryMatch(Map<String, ModelPricing> pricingMap, String candidate) {
        if (pricingMap.containsKey(candidate)) {
            return pricingMap.get(candidate);
        }
        // Progressive suffix stripping: "gpt-4o-2024-11-20" -> "gpt-4o-2024-11" -> "gpt-4o-2024" -> "gpt-4o"
        // The -1 limit preserves trailing empty segments so a name ending in '-' strips the
        // same number of levels as the reference implementation.
        String[] parts = candidate.split("-", -1);
        for (int i = parts.length - 1; i >= 1; i--) {
            StringBuilder sb = new StringBuilder();
            for (int j = 0; j < i; j++) {
                if (j > 0) sb.append("-");
                sb.append(parts[j]);
            }
            String joined = sb.toString();
            if (pricingMap.containsKey(joined)) {
                return pricingMap.get(joined);
            }
        }
        return null;
    }

    /**
     * effectiveRates holds the resolved rates.
     */
    public static class EffectiveRates {
        public double input;
        public double output;
        public double cacheRead;
        public double cacheWrite5m;
        public double cacheWrite1h;
    }

    /**
     * resolveRates selects the correct per-token rates.
     */
    public static EffectiveRates resolveRates(Usage usage, ModelPricing pricing) {
        EffectiveRates r = new EffectiveRates();
        r.input = pricing.getInputCostPerToken();
        r.output = pricing.getOutputCostPerToken();
        r.cacheRead = pricing.getCacheReadInputTokenCost();
        r.cacheWrite5m = pricing.getCacheCreationInputTokenCost();
        r.cacheWrite1h = pricing.getCacheCreationInputTokenCostAbove1hr();
        if (r.cacheWrite1h == 0) {
            r.cacheWrite1h = r.cacheWrite5m;
        }

        long tierTokens = usage.getInputTokensForTiering();
        if (tierTokens == 0) {
            tierTokens = usage.getPromptTokens();
        }

        // Context-window tier selection
        if (tierTokens > 272000 && pricing.getInputCostPerTokenAbove272k() > 0) {
            r.input = pricing.getInputCostPerTokenAbove272k();
            if (pricing.getOutputCostPerTokenAbove272k() > 0) {
                r.output = pricing.getOutputCostPerTokenAbove272k();
            }
            if (pricing.getCacheReadInputTokenCostAbove272k() > 0) {
                r.cacheRead = pricing.getCacheReadInputTokenCostAbove272k();
            }
        } else if (tierTokens > 200000 && pricing.getInputCostPerTokenAbove200k() > 0) {
            r.input = pricing.getInputCostPerTokenAbove200k();
            if (pricing.getOutputCostPerTokenAbove200k() > 0) {
                r.output = pricing.getOutputCostPerTokenAbove200k();
            }
            if (pricing.getCacheReadInputTokenCostAbove200k() > 0) {
                r.cacheRead = pricing.getCacheReadInputTokenCostAbove200k();
            }
            if (pricing.getCacheCreationInputTokenCostAbove200k() > 0) {
                r.cacheWrite5m = pricing.getCacheCreationInputTokenCostAbove200k();
                r.cacheWrite1h = pricing.getCacheCreationInputTokenCostAbove200k();
            }
        } else if (tierTokens > 128000 && pricing.getInputCostPerTokenAbove128k() > 0) {
            r.input = pricing.getInputCostPerTokenAbove128k();
            if (pricing.getOutputCostPerTokenAbove128k() > 0) {
                r.output = pricing.getOutputCostPerTokenAbove128k();
            }
        }

        // Service tier override
        String tier = usage.getServiceTier() != null ? usage.getServiceTier().toLowerCase(Locale.US) : "";
        switch (tier) {
            case "priority":
                if (tierTokens > 272000 && pricing.getInputCostPerTokenAbove272kPriority() > 0) {
                    r.input = pricing.getInputCostPerTokenAbove272kPriority();
                    if (pricing.getOutputCostPerTokenAbove272kPriority() > 0) {
                        r.output = pricing.getOutputCostPerTokenAbove272kPriority();
                    }
                    if (pricing.getCacheReadInputTokenCostAbove272kPriority() > 0) {
                        r.cacheRead = pricing.getCacheReadInputTokenCostAbove272kPriority();
                    }
                } else if (tierTokens > 200000 && pricing.getInputCostPerTokenAbove200kPriority() > 0) {
                    r.input = pricing.getInputCostPerTokenAbove200kPriority();
                    if (pricing.getOutputCostPerTokenAbove200kPriority() > 0) {
                        r.output = pricing.getOutputCostPerTokenAbove200kPriority();
                    }
                    if (pricing.getCacheReadInputTokenCostAbove200kPriority() > 0) {
                        r.cacheRead = pricing.getCacheReadInputTokenCostAbove200kPriority();
                    }
                } else if (pricing.getInputCostPerTokenPriority() > 0) {
                    r.input = pricing.getInputCostPerTokenPriority();
                    if (pricing.getOutputCostPerTokenPriority() > 0) {
                        r.output = pricing.getOutputCostPerTokenPriority();
                    }
                    if (pricing.getCacheReadInputTokenCostPriority() > 0) {
                        r.cacheRead = pricing.getCacheReadInputTokenCostPriority();
                    }
                }
                break;
            case "flex":
                if (pricing.getInputCostPerTokenFlex() > 0) {
                    r.input = pricing.getInputCostPerTokenFlex();
                    if (pricing.getOutputCostPerTokenFlex() > 0) {
                        r.output = pricing.getOutputCostPerTokenFlex();
                    }
                    if (pricing.getCacheReadInputTokenCostFlex() > 0) {
                        r.cacheRead = pricing.getCacheReadInputTokenCostFlex();
                    }
                }
                break;
            case "batch":
                if (pricing.getInputCostPerTokenBatches() > 0) {
                    r.input = pricing.getInputCostPerTokenBatches();
                    if (pricing.getOutputCostPerTokenBatches() > 0) {
                        r.output = pricing.getOutputCostPerTokenBatches();
                    }
                }
                break;
        }

        return r;
    }

    /**
     * genericCalculateCost computes cost in USD from normalized Usage and ModelPricing.
     */
    public static double genericCalculateCost(Usage usage, ModelPricing pricing) {
        EffectiveRates r = resolveRates(usage, pricing);

        // Regular prompt tokens
        long regularPromptTokens = usage.getPromptTokens() - usage.getCachedReadTokens()
                - usage.getCacheWriteTokens() - usage.getCacheWrite1hrTokens() - usage.getAudioInputTokens();
        if (regularPromptTokens < 0) {
            regularPromptTokens = 0;
        }

        // Regular completion tokens
        long regularCompletionTokens = usage.getCompletionTokens() - usage.getReasoningTokens()
                - usage.getAudioOutputTokens() - usage.getImageOutputTokens();
        if (regularCompletionTokens < 0) {
            regularCompletionTokens = 0;
        }

        double promptCost = regularPromptTokens * r.input;
        double completionCost = regularCompletionTokens * r.output;

        // Cache read cost
        double cacheReadCost = 0;
        if (pricing.getCacheReadInputTokenCostPerAudioToken() > 0) {
            long textCachedTokens = usage.getCachedReadTokens() - usage.getCachedAudioInputTokens();
            if (textCachedTokens < 0) {
                textCachedTokens = 0;
            }
            cacheReadCost = textCachedTokens * r.cacheRead
                    + usage.getCachedAudioInputTokens() * pricing.getCacheReadInputTokenCostPerAudioToken();
        } else {
            cacheReadCost = usage.getCachedReadTokens() * r.cacheRead;
        }

        // Cache write cost
        double cacheWriteCost = usage.getCacheWriteTokens() * r.cacheWrite5m
                + usage.getCacheWrite1hrTokens() * r.cacheWrite1h;

        // Reasoning tokens
        double reasoningRate = pricing.getOutputCostPerReasoningToken();
        if (reasoningRate == 0) {
            reasoningRate = r.output;
        }
        double reasoningCost = usage.getReasoningTokens() * reasoningRate;

        // Audio modality costs
        double audioInputRate = pricing.getInputCostPerAudioToken();
        if (audioInputRate == 0) {
            audioInputRate = r.input;
        }
        double audioInputCost = usage.getAudioInputTokens() * audioInputRate;

        double audioOutputRate = pricing.getOutputCostPerAudioToken();
        if (audioOutputRate == 0) {
            audioOutputRate = r.output;
        }
        double audioOutputCost = usage.getAudioOutputTokens() * audioOutputRate;

        // Image modality costs
        double imageOutputRate = pricing.getOutputCostPerImageToken();
        if (imageOutputRate == 0) {
            imageOutputRate = r.output;
        }
        double imageOutputCost = usage.getImageOutputTokens() * imageOutputRate;

        // Audio billed by duration
        double audioSecondsCost = usage.getAudioInputSeconds() * pricing.getInputCostPerAudioPerSecond();

        // Web search fee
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

        // Gemini Live tool-use tokens
        double toolUseCost = 0;
        if (usage.getToolUsePromptTokens() > 0) {
            if (pricing.getWebSearchCostPerRequest() > 0) {
                toolUseCost = pricing.getWebSearchCostPerRequest();
            } else {
                toolUseCost = usage.getToolUsePromptTokens() * r.input;
            }
        }

        return promptCost + completionCost + cacheReadCost + cacheWriteCost + reasoningCost
                + webSearchCost + toolUseCost + audioInputCost + audioOutputCost + imageOutputCost + audioSecondsCost;
    }
}
