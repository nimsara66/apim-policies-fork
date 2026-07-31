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

/**
 * ProviderCalculator is implemented by each provider-specific calculator.
 */
public interface ProviderCalculator {
    /**
     * Extracts token counts from the raw response (and optionally request)
     * body and returns a normalized Usage object.
     *
     * @param responseBody The raw JSON response body
     * @param requestBody  The raw JSON request body (may be null/empty)
     * @return Normalized Usage details
     * @throws Exception If parsing or normalization fails
     */
    Usage normalize(String responseBody, String requestBody) throws Exception;

    /**
     * Applies provider-specific post-calculation corrections
     * (e.g. geo/speed multipliers for Anthropic)
     * and returns the final cost in USD.
     *
     * @param baseCost The base cost calculated using generic cost logic
     * @param usage    The normalized Usage details
     * @param pricing  The model pricing configuration
     * @return Final adjusted cost in USD
     */
    double adjust(double baseCost, Usage usage, ModelPricing pricing);
}
