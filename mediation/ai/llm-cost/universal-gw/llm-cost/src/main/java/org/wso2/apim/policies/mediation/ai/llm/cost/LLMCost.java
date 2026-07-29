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
import org.apache.axis2.Constants;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.apache.synapse.ManagedLifecycle;
import org.apache.synapse.MessageContext;
import org.apache.synapse.commons.json.JsonUtil;
import org.apache.synapse.core.SynapseEnvironment;
import org.apache.synapse.core.axis2.Axis2MessageContext;
import org.apache.synapse.mediators.AbstractMediator;

import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;

/**
 * LLMCost is a Synapse mediator that calculates the monetary cost of an LLM API call.
 *
 * <p>It runs on both flows of a single API invocation:</p>
 * <ul>
 *   <li><b>Request flow</b> buffers the request payload and path, because some pricing inputs
 *       (Anthropic {@code speed}, {@code web_search_options.search_context_size}, and the Gemini
 *       model name in the URL) exist only on the request side.</li>
 *   <li><b>Response flow</b> reads the LLM response, normalises token usage, prices it, and
 *       publishes the result.</li>
 * </ul>
 *
 * <p>Results are published as the Synapse message-context properties {@value #COST_PROPERTY}
 * (a USD amount formatted to 10 decimal places) and {@value #COST_STATUS_PROPERTY}
 * ({@value #STATUS_CALCULATED} or {@value #STATUS_NOT_CALCULATED}). The status disambiguates a
 * genuine zero cost from a failed calculation. Optionally the same values can be echoed as
 * response headers; see {@link #setExposeCostHeaders(boolean)}.</p>
 *
 * <p><b>Streaming responses are not supported.</b> The Synapse {@code Mediator} contract delivers
 * one fully built message rather than a stream of chunks, so token usage spread across
 * server-sent events cannot be accumulated. Streamed responses are detected and reported as
 * {@value #STATUS_NOT_CALCULATED} rather than being silently mispriced.</p>
 */
public class LLMCost extends AbstractMediator implements ManagedLifecycle {

    private static final Log log = LogFactory.getLog(LLMCost.class);

    static final String REQUEST_PAYLOAD_KEY = "LLM_REQUEST_PAYLOAD";
    static final String REQUEST_PATH_KEY = "LLM_REQUEST_PATH";

    static final String COST_PROPERTY = "x-llm-cost";
    static final String COST_STATUS_PROPERTY = "x-llm-cost-status";

    static final String STATUS_CALCULATED = "calculated";
    static final String STATUS_NOT_CALCULATED = "not_calculated";

    private static final String COST_FORMAT = "%.10f";
    private static final String EVENT_STREAM_CONTENT_TYPE = "text/event-stream";
    private static final String SSE_DATA_PREFIX = "data: ";
    private static final String SSE_EVENT_PREFIX = "event:";
    private static final String MODELS_PATH_SEGMENT = "/models/";

    private String pricingUrl;
    private String pricingFile;
    private boolean exposeCostHeaders = false;

    private volatile PricingRegistry pricingRegistry;

    // One-shot warning latches; these guard against per-request log flooding.
    private volatile boolean warnedMissingRequestPayload = false;
    private volatile boolean warnedStreamingUnsupported = false;

    public String getPricingUrl() {
        return this.pricingUrl;
    }

    public void setPricingUrl(String pricingUrl) {
        this.pricingUrl = pricingUrl;
    }

    public String getPricingFile() {
        return this.pricingFile;
    }

    public void setPricingFile(String pricingFile) {
        this.pricingFile = pricingFile;
    }

    public boolean isExposeCostHeaders() {
        return this.exposeCostHeaders;
    }

    /**
     * When enabled, the calculated cost is also written to the response transport headers and is
     * therefore visible to the API consumer. Disabled by default: the cost of serving a request
     * is operator information, and the message-context properties are the intended integration
     * point for downstream policies.
     *
     * @param exposeCostHeaders true to echo the cost in response headers
     */
    public void setExposeCostHeaders(boolean exposeCostHeaders) {
        this.exposeCostHeaders = exposeCostHeaders;
    }

    @Override
    public void init(SynapseEnvironment synapseEnvironment) {
        pricingRegistry = PricingRegistry.acquire(pricingUrl, pricingFile);
    }

    @Override
    public void destroy() {
        PricingRegistry registry = pricingRegistry;
        pricingRegistry = null;
        if (registry != null) {
            registry.release();
        }
    }

    @Override
    public boolean mediate(MessageContext messageContext) {
        if (messageContext.isResponse()) {
            return mediateResponse(messageContext);
        }
        return mediateRequest(messageContext);
    }

    /**
     * Buffers the request payload and path for use by the response flow.
     */
    private boolean mediateRequest(MessageContext messageContext) {
        try {
            org.apache.axis2.context.MessageContext axis2MC =
                    ((Axis2MessageContext) messageContext).getAxis2MessageContext();

            String requestPayload = extractJsonPayload(axis2MC);
            if (requestPayload != null && !requestPayload.isEmpty()) {
                messageContext.setProperty(REQUEST_PAYLOAD_KEY, requestPayload);
            }

            String restUrlPostfix = (String) axis2MC.getProperty("REST_URL_POSTFIX");
            if (restUrlPostfix != null) {
                messageContext.setProperty(REQUEST_PATH_KEY, restUrlPostfix);
            } else if (messageContext.getTo() != null) {
                messageContext.setProperty(REQUEST_PATH_KEY, messageContext.getTo().getAddress());
            }
        } catch (Exception e) {
            log.warn("llm-cost: failed to buffer request flow details", e);
        }
        return true;
    }

    /**
     * Prices the LLM response and publishes the result.
     */
    private boolean mediateResponse(MessageContext messageContext) {
        org.apache.axis2.context.MessageContext axis2MC =
                ((Axis2MessageContext) messageContext).getAxis2MessageContext();

        String requestPayload = (String) messageContext.getProperty(REQUEST_PAYLOAD_KEY);
        String requestPath = (String) messageContext.getProperty(REQUEST_PATH_KEY);

        if (requestPayload == null && !warnedMissingRequestPayload) {
            warnedMissingRequestPayload = true;
            log.warn("llm-cost: no buffered request payload was found on the response flow. "
                    + "Attach this policy to BOTH the request and response flows; otherwise "
                    + "request-side pricing inputs (Anthropic speed, web search context size, and "
                    + "the Gemini model name in the URL path) cannot be read and costs may be "
                    + "understated.");
        }

        // Streaming responses cannot be priced; see the class javadoc.
        if (isStreamingResponse(axis2MC)) {
            reportStreamingUnsupported();
            return setCostMetadata(messageContext, 0.0, STATUS_NOT_CALCULATED);
        }

        String responsePayload = extractJsonPayload(axis2MC);
        if (responsePayload == null || responsePayload.isEmpty()) {
            log.warn("llm-cost: empty response payload, skipping cost calculation");
            return setCostMetadata(messageContext, 0.0, STATUS_NOT_CALCULATED);
        }
        if (looksLikeServerSentEvents(responsePayload)) {
            reportStreamingUnsupported();
            return setCostMetadata(messageContext, 0.0, STATUS_NOT_CALCULATED);
        }

        PricingRegistry registry = resolveRegistry();
        if (registry == null || !registry.isLoaded()) {
            log.warn("llm-cost: pricing database is not available, skipping cost calculation");
            return setCostMetadata(messageContext, 0.0, STATUS_NOT_CALCULATED);
        }
        Map<String, ModelPricing> pricingMap = registry.getPricing();

        JsonObject responseObject;
        try {
            responseObject = JsonParser.parseString(responsePayload).getAsJsonObject();
        } catch (Exception e) {
            log.warn("llm-cost: could not parse response body as a JSON object, "
                    + "skipping cost calculation");
            return setCostMetadata(messageContext, 0.0, STATUS_NOT_CALCULATED);
        }

        String modelName = extractModelName(responseObject);
        if (modelName.isEmpty()) {
            modelName = modelNameFromRequest(requestPayload, requestPath);
        }
        if (modelName.isEmpty()) {
            log.warn("llm-cost: no model name found in response or request context");
            return setCostMetadata(messageContext, 0.0, STATUS_NOT_CALCULATED);
        }

        ModelPricing pricing = PricingCalculator.lookupPricing(pricingMap, modelName);
        if (pricing == null) {
            log.warn("llm-cost: no pricing entry for model: " + modelName);
            return setCostMetadata(messageContext, 0.0, STATUS_NOT_CALCULATED);
        }

        ProviderCalculator calculator = PricingCalculator.selectCalculator(pricing.getProvider());
        if (calculator == null) {
            log.warn("llm-cost: unsupported provider: " + pricing.getProvider()
                    + " for model: " + modelName);
            return setCostMetadata(messageContext, 0.0, STATUS_NOT_CALCULATED);
        }

        try {
            Usage usage = calculator.normalize(responsePayload, requestPayload);
            double baseCost = PricingCalculator.genericCalculateCost(usage, pricing);
            double finalCost = calculator.adjust(baseCost, usage, pricing);

            if (log.isDebugEnabled()) {
                log.debug("llm-cost: calculated cost for model " + modelName
                        + " (" + pricing.getProvider() + "): " + finalCost);
            }
            return setCostMetadata(messageContext, finalCost, STATUS_CALCULATED);
        } catch (Exception e) {
            log.warn("llm-cost: failed to normalize or calculate cost for model " + modelName, e);
            return setCostMetadata(messageContext, 0.0, STATUS_NOT_CALCULATED);
        }
    }

    /**
     * Returns the pricing registry, acquiring it on demand if {@link #init(SynapseEnvironment)}
     * was never called.
     */
    private PricingRegistry resolveRegistry() {
        PricingRegistry registry = pricingRegistry;
        if (registry == null) {
            synchronized (this) {
                if (pricingRegistry == null) {
                    init(null);
                }
                registry = pricingRegistry;
            }
        }
        return registry;
    }

    /**
     * Extracts the model name from the response body. Providers place it in different fields:
     * {@code $.model} (OpenAI, Anthropic, Mistral), {@code $.modelVersion} (Gemini), or
     * {@code $.message.model} (Anthropic streaming envelope).
     */
    private String extractModelName(JsonObject responseObject) {
        String modelName = getString(responseObject, "model");
        if (modelName.isEmpty()) {
            modelName = getString(responseObject, "modelVersion");
        }
        if (modelName.isEmpty() && responseObject.has("message")
                && responseObject.get("message").isJsonObject()) {
            modelName = getString(responseObject.getAsJsonObject("message"), "model");
        }
        return modelName;
    }

    /**
     * Falls back to the request when the response carries no model name. Checks the request
     * body's {@code model} field first, then a {@code /models/{name}} path segment used by
     * Gemini and Vertex AI.
     */
    private String modelNameFromRequest(String requestPayload, String requestPath) {
        if (requestPayload != null && !requestPayload.trim().isEmpty()) {
            try {
                JsonObject requestObject = JsonParser.parseString(requestPayload).getAsJsonObject();
                String modelName = getString(requestObject, "model");
                if (!modelName.isEmpty()) {
                    return modelName;
                }
            } catch (Exception ignored) {
                // Request body is not a JSON object; fall through to the path check.
            }
        }
        if (requestPath != null) {
            int index = requestPath.indexOf(MODELS_PATH_SEGMENT);
            if (index >= 0) {
                String rest = requestPath.substring(index + MODELS_PATH_SEGMENT.length());
                int end = indexOfAny(rest, "/:");
                if (end < 0) {
                    end = rest.length();
                }
                if (end > 0) {
                    return rest.substring(0, end);
                }
            }
        }
        return "";
    }

    /**
     * Reads the JSON payload of a message, returning null when the message has no JSON body.
     */
    private String extractJsonPayload(org.apache.axis2.context.MessageContext axis2MC) {
        try {
            if (!JsonUtil.hasAJsonPayload(axis2MC)) {
                return null;
            }
            return JsonUtil.jsonPayloadToString(axis2MC);
        } catch (Exception e) {
            if (log.isDebugEnabled()) {
                log.debug("llm-cost: could not read JSON payload from message context", e);
            }
            return null;
        }
    }

    /**
     * Detects a server-sent events response from its content type.
     */
    private boolean isStreamingResponse(org.apache.axis2.context.MessageContext axis2MC) {
        String contentType = null;
        Object messageType = axis2MC.getProperty(Constants.Configuration.CONTENT_TYPE);
        if (messageType != null) {
            contentType = messageType.toString();
        }
        if (contentType == null) {
            Object headers = axis2MC.getProperty(
                    org.apache.axis2.context.MessageContext.TRANSPORT_HEADERS);
            if (headers instanceof Map) {
                Object headerValue = ((Map<?, ?>) headers).get("Content-Type");
                if (headerValue == null) {
                    headerValue = ((Map<?, ?>) headers).get("content-type");
                }
                if (headerValue != null) {
                    contentType = headerValue.toString();
                }
            }
        }
        return contentType != null
                && contentType.toLowerCase(Locale.US).contains(EVENT_STREAM_CONTENT_TYPE);
    }

    /**
     * Secondary detection for a buffered SSE body that reached us with a JSON content type.
     */
    private boolean looksLikeServerSentEvents(String body) {
        if (body == null) {
            return false;
        }
        for (String line : body.split("\n")) {
            if (line.startsWith(SSE_DATA_PREFIX) || line.startsWith(SSE_EVENT_PREFIX)) {
                return true;
            }
        }
        return false;
    }

    private void reportStreamingUnsupported() {
        if (!warnedStreamingUnsupported) {
            warnedStreamingUnsupported = true;
            log.warn("llm-cost: streaming (text/event-stream) responses are not supported by this "
                    + "policy; cost will be reported as " + STATUS_NOT_CALCULATED + ". "
                    + "Disable response streaming on this API to enable cost calculation.");
        } else if (log.isDebugEnabled()) {
            log.debug("llm-cost: skipping cost calculation for a streaming response");
        }
    }

    /**
     * Publishes the cost and status as message-context properties, and optionally as response
     * headers when {@code exposeCostHeaders} is enabled.
     *
     * @return always true, so mediation continues regardless of the outcome
     */
    private boolean setCostMetadata(MessageContext messageContext, double cost, String status) {
        String costValue = String.format(Locale.US, COST_FORMAT, cost);

        messageContext.setProperty(COST_PROPERTY, costValue);
        messageContext.setProperty(COST_STATUS_PROPERTY, status);

        if (exposeCostHeaders) {
            org.apache.axis2.context.MessageContext axis2MC =
                    ((Axis2MessageContext) messageContext).getAxis2MessageContext();
            Object existingHeaders = axis2MC.getProperty(
                    org.apache.axis2.context.MessageContext.TRANSPORT_HEADERS);

            Map<String, String> headers;
            if (existingHeaders instanceof Map) {
                @SuppressWarnings("unchecked")
                Map<String, String> typedHeaders = (Map<String, String>) existingHeaders;
                headers = typedHeaders;
            } else {
                headers = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
                axis2MC.setProperty(
                        org.apache.axis2.context.MessageContext.TRANSPORT_HEADERS, headers);
            }
            headers.put(COST_PROPERTY, costValue);
            headers.put(COST_STATUS_PROPERTY, status);
        }
        return true;
    }

    private static String getString(JsonObject object, String member) {
        if (object != null && object.has(member) && !object.get(member).isJsonNull()) {
            return object.get(member).getAsString();
        }
        return "";
    }

    private static int indexOfAny(String str, String chars) {
        for (int i = 0; i < str.length(); i++) {
            if (chars.indexOf(str.charAt(i)) != -1) {
                return i;
            }
        }
        return -1;
    }

    @Override
    public boolean isContentAware() {
        return true;
    }
}
