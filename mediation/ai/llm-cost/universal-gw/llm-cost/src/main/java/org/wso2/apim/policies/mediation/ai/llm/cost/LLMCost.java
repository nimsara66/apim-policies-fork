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
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.apache.synapse.ManagedLifecycle;
import org.apache.synapse.MessageContext;
import org.apache.synapse.core.SynapseEnvironment;
import org.apache.synapse.mediators.AbstractMediator;
import org.apache.synapse.commons.json.JsonUtil;
import org.apache.synapse.core.axis2.Axis2MessageContext;

import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;

/**
 * LLMCost is a Synapse Mediator that calculates the cost of an LLM call.
 * It buffers request and response payloads, normalizes token usage,
 * and sets downstream headers/properties 'x-llm-cost' and 'x-llm-cost-status'.
 */
public class LLMCost extends AbstractMediator implements ManagedLifecycle {
    private static final Log log = LogFactory.getLog(LLMCost.class);

    private static final String REQUEST_PAYLOAD_KEY = "LLM_REQUEST_PAYLOAD";
    private static final String REQUEST_PATH_KEY = "LLM_REQUEST_PATH";

    private static final String SSE_DATA_PREFIX = "data: ";
    private static final String SSE_EVENT_PREFIX = "event:";
    private static final String SSE_DONE = "[DONE]";

    private static final Map<String, Map<String, ModelPricing>> pricingCache = new ConcurrentHashMap<>();

    private String pricingFile;
    private Map<String, ModelPricing> pricingMap;
    private volatile boolean initialized = false;

    public String getPricingFile() {
        return this.pricingFile;
    }

    public void setPricingFile(String pricingFile) {
        this.pricingFile = pricingFile;
    }

    @Override
    public void init(SynapseEnvironment env) {
        ensureInitialized();
    }

    @Override
    public void destroy() {
        // No-op
    }

    private void ensureInitialized() {
        if (!initialized) {
            synchronized (this) {
                if (!initialized) {
                    if (pricingFile == null || pricingFile.isEmpty()) {
                        log.error("llm-cost: pricingFile is not configured.");
                        return;
                    }
                    try {
                        this.pricingMap = loadPricingFromFile(pricingFile);
                        this.initialized = true;
                        log.info("llm-cost: loaded pricing file " + pricingFile + " with " + pricingMap.size() + " entries.");
                    } catch (Exception e) {
                        log.error("llm-cost: failed to load pricing file: " + pricingFile, e);
                    }
                }
            }
        }
    }

    private static Map<String, ModelPricing> loadPricingFromFile(String path) throws Exception {
        if (pricingCache.containsKey(path)) {
            return pricingCache.get(path);
        }
        Map<String, ModelPricing> pm = loadPricingFromDisk(path);
        pricingCache.put(path, pm);
        return pm;
    }

    private static Map<String, ModelPricing> loadPricingFromDisk(String path) throws Exception {
        byte[] bytes = java.nio.file.Files.readAllBytes(java.nio.file.Paths.get(path));
        String content = new String(bytes, java.nio.charset.StandardCharsets.UTF_8);

        JsonObject raw = JsonParser.parseString(content).getAsJsonObject();
        Map<String, ModelPricing> pm = new java.util.HashMap<>();
        Gson gson = new Gson();
        for (Map.Entry<String, JsonElement> entry : raw.entrySet()) {
            try {
                ModelPricing p = ModelPricing.fromJsonObject(entry.getValue().getAsJsonObject());
                pm.put(entry.getKey(), p);
            } catch (Exception e) {
                log.warn("llm-cost: skipping invalid pricing entry for key: " + entry.getKey(), e);
            }
        }
        if (pm.isEmpty()) {
            throw new Exception("pricing file is empty or has no entries");
        }
        return pm;
    }

    @Override
    public boolean mediate(MessageContext messageContext) {
        if (messageContext.isResponse()) {
            return mediateResponse(messageContext);
        } else {
            return mediateRequest(messageContext);
        }
    }

    private boolean mediateRequest(MessageContext messageContext) {
        try {
            org.apache.axis2.context.MessageContext axis2MC =
                    ((Axis2MessageContext) messageContext).getAxis2MessageContext();
            String requestPayload = JsonUtil.jsonPayloadToString(axis2MC);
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
            log.warn("llm-cost: failed to process request flow details", e);
        }
        return true;
    }

    private boolean mediateResponse(MessageContext messageContext) {
        String requestPayload = (String) messageContext.getProperty(REQUEST_PAYLOAD_KEY);
        String requestPath = (String) messageContext.getProperty(REQUEST_PATH_KEY);

        org.apache.axis2.context.MessageContext axis2MC =
                ((Axis2MessageContext) messageContext).getAxis2MessageContext();
        String responsePayload = JsonUtil.jsonPayloadToString(axis2MC);

        if (responsePayload == null || responsePayload.isEmpty()) {
            log.warn("llm-cost: empty response payload, skipping cost calculation");
            setCostMetadata(messageContext, 0.0, "not_calculated");
            return true;
        }

        ensureInitialized();
        if (!initialized || pricingMap == null) {
            log.warn("llm-cost: mediator not initialized, skipping cost calculation");
            setCostMetadata(messageContext, 0.0, "not_calculated");
            return true;
        }

        if (isSSEContent(responsePayload)) {
            try {
                responsePayload = mergeSSEEvents(responsePayload);
            } catch (Exception e) {
                log.warn("llm-cost: failed to merge SSE events: " + e.getMessage());
                setCostMetadata(messageContext, 0.0, "not_calculated");
                return true;
            }
        }

        String modelName = "";
        try {
            JsonObject respObj = JsonParser.parseString(responsePayload).getAsJsonObject();
            if (respObj.has("model") && !respObj.get("model").isJsonNull()) {
                modelName = respObj.get("model").getAsString();
            }
            if (modelName.isEmpty() && respObj.has("modelVersion") && !respObj.get("modelVersion").isJsonNull()) {
                modelName = respObj.get("modelVersion").getAsString();
            }
            if (modelName.isEmpty() && respObj.has("message") && respObj.get("message").isJsonObject()) {
                JsonObject message = respObj.getAsJsonObject("message");
                if (message.has("model") && !message.get("model").isJsonNull()) {
                    modelName = message.get("model").getAsString();
                }
            }
        } catch (Exception ignored) {
        }

        if (modelName == null || modelName.isEmpty()) {
            modelName = modelNameFromRequest(requestPayload, requestPath);
        }

        if (modelName == null || modelName.isEmpty()) {
            log.warn("llm-cost: no model name found in response or request context");
            setCostMetadata(messageContext, 0.0, "not_calculated");
            return true;
        }

        ModelPricing pricing = PricingCalculator.lookupPricing(pricingMap, modelName);
        if (pricing == null) {
            log.warn("llm-cost: no pricing entry for model: " + modelName);
            setCostMetadata(messageContext, 0.0, "not_calculated");
            return true;
        }

        ProviderCalculator calc = PricingCalculator.selectCalculator(pricing.getProvider());
        if (calc == null) {
            log.warn("llm-cost: unsupported provider: " + pricing.getProvider() + " for model: " + modelName);
            setCostMetadata(messageContext, 0.0, "not_calculated");
            return true;
        }

        try {
            Usage usage = calc.normalize(responsePayload, requestPayload);
            double baseCost = PricingCalculator.genericCalculateCost(usage, pricing);
            double finalCost = calc.adjust(baseCost, usage, pricing);

            setCostMetadata(messageContext, finalCost, "calculated");
            if (log.isDebugEnabled()) {
                log.debug("llm-cost: calculated cost for model " + modelName + " (" + pricing.getProvider() + "): " + finalCost);
            }
        } catch (Exception e) {
            log.warn("llm-cost: failed to normalize or calculate cost", e);
            setCostMetadata(messageContext, 0.0, "not_calculated");
        }

        return true;
    }

    private boolean isSSEContent(String body) {
        if (body == null) {
            return false;
        }
        String[] lines = body.split("\n");
        for (String line : lines) {
            if (line.startsWith(SSE_DATA_PREFIX) || line.startsWith(SSE_EVENT_PREFIX)) {
                return true;
            }
        }
        return false;
    }

    private String mergeSSEEvents(String body) throws Exception {
        JsonObject merged = new JsonObject();
        String[] lines = body.split("\n");
        for (String line : lines) {
            line = line.trim();
            String value = "";
            if (line.startsWith(SSE_DATA_PREFIX)) {
                value = line.substring(SSE_DATA_PREFIX.length()).trim();
            } else if (line.startsWith(SSE_EVENT_PREFIX)) {
                value = line.substring(SSE_EVENT_PREFIX.length()).trim();
            } else {
                continue;
            }

            if (SSE_DONE.equals(value) || value.isEmpty()) {
                continue;
            }

            try {
                JsonObject event = JsonParser.parseString(value).getAsJsonObject();
                for (Map.Entry<String, JsonElement> entry : event.entrySet()) {
                    String key = entry.getKey();
                    JsonElement val = entry.getValue();

                    if (("usage".equals(key) || "usageMetadata".equals(key)) && val.isJsonObject()) {
                        JsonObject newMap = val.getAsJsonObject();
                        if (merged.has(key) && merged.get(key).isJsonObject()) {
                            JsonObject existing = merged.getAsJsonObject(key);
                            for (Map.Entry<String, JsonElement> e : newMap.entrySet()) {
                                existing.add(e.getKey(), e.getValue());
                            }
                            continue;
                        }
                    }
                    merged.add(key, val);
                }
            } catch (Exception ignored) {
                // Skip invalid JSON lines
            }
        }

        if (merged.size() == 0) {
            throw new Exception("no valid SSE events found");
        }

        return merged.toString();
    }

    private String modelNameFromRequest(String requestPayload, String requestPath) {
        if (requestPayload != null && !requestPayload.trim().isEmpty()) {
            try {
                JsonObject reqObj = JsonParser.parseString(requestPayload).getAsJsonObject();
                if (reqObj.has("model") && !reqObj.get("model").isJsonNull()) {
                    return reqObj.get("model").getAsString();
                }
            } catch (Exception ignored) {
            }
        }
        if (requestPath != null) {
            int i = requestPath.indexOf("/models/");
            if (i >= 0) {
                String rest = requestPath.substring(i + "/models/".length());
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

    private int indexOfAny(String str, String chars) {
        for (int i = 0; i < str.length(); i++) {
            if (chars.indexOf(str.charAt(i)) != -1) {
                return i;
            }
        }
        return -1;
    }

    private void setCostMetadata(MessageContext messageContext, double cost, String status) {
        String costStr = String.format(Locale.US, "%.10f", cost);

        // 1. Set properties on Synapse MessageContext
        messageContext.setProperty("x-llm-cost", costStr);
        messageContext.setProperty("x-llm-cost-status", status);

        // 2. Set headers on transport
        org.apache.axis2.context.MessageContext axis2MC =
                ((Axis2MessageContext) messageContext).getAxis2MessageContext();
        Map<String, String> headers = (Map<String, String>) axis2MC.getProperty(
                org.apache.axis2.context.MessageContext.TRANSPORT_HEADERS);
        if (headers == null) {
            headers = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
            axis2MC.setProperty(org.apache.axis2.context.MessageContext.TRANSPORT_HEADERS, headers);
        }
        headers.put("x-llm-cost", costStr);
        headers.put("x-llm-cost-status", status);
    }

    @Override
    public boolean isContentAware() {
        return true;
    }
}
