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
import com.google.gson.JsonParser;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Holds the model pricing database for one configured source and keeps it up to date.
 *
 * <p>A registry is shared by every {@link LLMCost} mediator instance configured with the same
 * source, so N APIs using the same pricing URL parse the JSON once and share a single refresh
 * timer rather than holding N copies.</p>
 *
 * <p>Loading behaviour:</p>
 * <ul>
 *   <li><b>Initial load</b> happens once, synchronously, at mediator init (deployment time).
 *       Sources are tried in order: remote URL, local file, bundled classpath resource.
 *       The first one that yields a non-empty map wins.</li>
 *   <li><b>Refresh</b> runs on a shared background daemon thread, never on a request thread,
 *       and only when a remote URL is configured. A failed refresh logs a warning and keeps
 *       the previously loaded prices -- it never falls back to the bundled resource, because
 *       silently reverting good remote prices to stale bundled ones would misprice traffic.</li>
 * </ul>
 */
final class PricingRegistry {

    private static final Log log = LogFactory.getLog(PricingRegistry.class);

    static final String DEFAULT_PRICING_RESOURCE = "model_prices.json";

    private static final long REFRESH_INTERVAL_MS = 60 * 60 * 1000L;
    private static final int CONNECT_TIMEOUT_MS = 5000;
    private static final int READ_TIMEOUT_MS = 10000;

    /** All live registries, keyed by source descriptor. Guarded by its own monitor. */
    private static final Map<String, PricingRegistry> REGISTRIES = new HashMap<>();

    /** Single shared daemon thread used for every registry's periodic refresh. */
    private static final ScheduledExecutorService SCHEDULER =
            Executors.newSingleThreadScheduledExecutor(runnable -> {
                Thread thread = new Thread(runnable, "llm-cost-pricing-refresh");
                thread.setDaemon(true);
                return thread;
            });

    private final String key;
    private final String url;
    private final String file;
    private final AtomicInteger refCount = new AtomicInteger();

    /** Read on request threads, written by init and by the refresh thread. */
    private volatile Map<String, ModelPricing> pricing = Collections.emptyMap();

    private ScheduledFuture<?> refreshTask;

    private PricingRegistry(String key, String url, String file) {
        this.key = key;
        this.url = url;
        this.file = file;
    }

    /**
     * Returns the registry for the given configuration, creating and loading it on first use.
     * The caller must invoke {@link #release()} when its mediator is destroyed.
     *
     * @param pricingUrl  remote pricing URL, may be null or empty
     * @param pricingFile local pricing file path, may be null or empty; an http(s) value here
     *                    is treated as a remote URL for backwards compatibility
     * @return a shared, loaded registry
     */
    static PricingRegistry acquire(String pricingUrl, String pricingFile) {
        String resolvedUrl = trimToNull(pricingUrl);
        String resolvedFile = trimToNull(pricingFile);

        // Backwards compatibility: a URL supplied via the pricingFile attribute is honoured.
        if (resolvedUrl == null && isHttpUrl(resolvedFile)) {
            resolvedUrl = resolvedFile;
            resolvedFile = null;
        }
        if (isHttpUrl(resolvedFile)) {
            resolvedFile = null;
        }

        String key = "url=" + resolvedUrl + "|file=" + resolvedFile;

        PricingRegistry registry;
        synchronized (REGISTRIES) {
            registry = REGISTRIES.get(key);
            if (registry == null) {
                registry = new PricingRegistry(key, resolvedUrl, resolvedFile);
                // Blocking I/O here is intentional: this runs at deployment time, not on a
                // request thread.
                registry.initialLoad();
                registry.scheduleRefresh();
                REGISTRIES.put(key, registry);
            }
            registry.refCount.incrementAndGet();
        }
        return registry;
    }

    /**
     * Releases one reference. When the last mediator using this source is destroyed the
     * refresh task is cancelled and the registry is discarded.
     */
    void release() {
        synchronized (REGISTRIES) {
            if (refCount.decrementAndGet() <= 0) {
                REGISTRIES.remove(key);
                if (refreshTask != null) {
                    refreshTask.cancel(false);
                    refreshTask = null;
                }
            }
        }
    }

    /**
     * Returns the current pricing map. Never null; empty when no source could be loaded.
     */
    Map<String, ModelPricing> getPricing() {
        return pricing;
    }

    /**
     * Returns true when a usable pricing database is available.
     */
    boolean isLoaded() {
        return !pricing.isEmpty();
    }

    /**
     * Loads pricing from the first available source: remote URL, then local file, then the
     * bundled classpath resource.
     */
    private void initialLoad() {
        Map<String, ModelPricing> loaded = null;
        String source = null;

        if (url != null) {
            try {
                loaded = loadFromUrl(url);
                source = "remote URL (" + url + ")";
            } catch (Exception e) {
                log.warn("llm-cost: failed to fetch pricing from remote URL " + url + ". " + e.getMessage());
            }
        }

        if (isEmpty(loaded) && file != null) {
            try {
                loaded = loadFromDisk(file);
                source = "local file (" + file + ")";
            } catch (Exception e) {
                log.warn("llm-cost: failed to load pricing from file " + file + ". " + e.getMessage());
            }
        }

        if (isEmpty(loaded)) {
            try {
                loaded = loadFromClasspath(DEFAULT_PRICING_RESOURCE);
                source = "bundled classpath resource (" + DEFAULT_PRICING_RESOURCE + ")";
            } catch (Exception e) {
                log.error("llm-cost: failed to load bundled pricing resource " + DEFAULT_PRICING_RESOURCE, e);
            }
        }

        if (!isEmpty(loaded)) {
            pricing = loaded;
            log.info("llm-cost: loaded pricing database from " + source + " with " + loaded.size() + " entries.");
        } else {
            log.error("llm-cost: unable to load a pricing database from any source; "
                    + "LLM costs will be reported as not_calculated.");
        }
    }

    /**
     * Schedules the periodic refresh. Only remote sources are refreshed; a local file or the
     * bundled resource is read once at startup.
     */
    private void scheduleRefresh() {
        if (url == null) {
            return;
        }
        refreshTask = SCHEDULER.scheduleWithFixedDelay(
                this::refresh, REFRESH_INTERVAL_MS, REFRESH_INTERVAL_MS, TimeUnit.MILLISECONDS);
    }

    /**
     * Re-fetches the remote pricing file. On any failure the previously loaded prices are
     * retained. Never propagates an exception, which would cancel the scheduled task.
     */
    private void refresh() {
        try {
            Map<String, ModelPricing> refreshed = loadFromUrl(url);
            if (!isEmpty(refreshed)) {
                pricing = refreshed;
                log.info("llm-cost: refreshed pricing database from " + url
                        + " with " + refreshed.size() + " entries.");
            } else {
                log.warn("llm-cost: pricing refresh from " + url
                        + " returned no entries; keeping previously loaded prices.");
            }
        } catch (Exception e) {
            log.warn("llm-cost: pricing refresh from " + url
                    + " failed; keeping previously loaded prices. " + e.getMessage());
        }
    }

    private static Map<String, ModelPricing> loadFromUrl(String urlString) throws Exception {
        HttpURLConnection connection = (HttpURLConnection) new URL(urlString).openConnection();
        try {
            connection.setRequestMethod("GET");
            connection.setConnectTimeout(CONNECT_TIMEOUT_MS);
            connection.setReadTimeout(READ_TIMEOUT_MS);
            connection.setRequestProperty("Accept", "application/json");

            int statusCode = connection.getResponseCode();
            if (statusCode != HttpURLConnection.HTTP_OK) {
                throw new IllegalStateException("HTTP request failed with status code: " + statusCode);
            }
            try (InputStream is = connection.getInputStream()) {
                return parsePricingJson(readAll(is));
            }
        } finally {
            connection.disconnect();
        }
    }

    private static Map<String, ModelPricing> loadFromDisk(String path) throws Exception {
        byte[] bytes = Files.readAllBytes(Paths.get(path));
        return parsePricingJson(new String(bytes, StandardCharsets.UTF_8));
    }

    private static Map<String, ModelPricing> loadFromClasspath(String resourceName) throws Exception {
        InputStream is = PricingRegistry.class.getClassLoader().getResourceAsStream(resourceName);
        if (is == null) {
            is = Thread.currentThread().getContextClassLoader().getResourceAsStream(resourceName);
        }
        if (is == null) {
            throw new IllegalStateException("resource not found on classpath: " + resourceName);
        }
        try (InputStream stream = is) {
            return parsePricingJson(readAll(stream));
        }
    }

    private static String readAll(InputStream is) throws Exception {
        StringBuilder sb = new StringBuilder();
        try (InputStreamReader isr = new InputStreamReader(is, StandardCharsets.UTF_8);
             BufferedReader reader = new BufferedReader(isr)) {
            String line;
            while ((line = reader.readLine()) != null) {
                sb.append(line);
            }
        }
        return sb.toString();
    }

    /**
     * Parses a pricing JSON document into model key to {@link ModelPricing} entries.
     * Individual malformed entries are skipped rather than failing the whole document.
     */
    static Map<String, ModelPricing> parsePricingJson(String jsonContent) throws Exception {
        JsonObject raw = JsonParser.parseString(jsonContent).getAsJsonObject();
        Map<String, ModelPricing> parsed = new HashMap<>(raw.size());
        for (Map.Entry<String, JsonElement> entry : raw.entrySet()) {
            try {
                parsed.put(entry.getKey(), ModelPricing.fromJsonObject(entry.getValue().getAsJsonObject()));
            } catch (Exception e) {
                log.warn("llm-cost: skipping invalid pricing entry for key: " + entry.getKey(), e);
            }
        }
        if (parsed.isEmpty()) {
            throw new IllegalStateException("pricing JSON is empty or has no valid entries");
        }
        return parsed;
    }

    private static boolean isEmpty(Map<String, ModelPricing> map) {
        return map == null || map.isEmpty();
    }

    private static boolean isHttpUrl(String value) {
        return value != null && (value.startsWith("http://") || value.startsWith("https://"));
    }

    private static String trimToNull(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }
}
