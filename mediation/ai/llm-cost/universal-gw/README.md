# LLM Cost Mediator for WSO2 API Manager Universal Gateway

The **LLM Cost** mediator is a custom Synapse mediator for the **WSO2 API Manager Universal Gateway**. It calculates the monetary cost (USD) of each LLM API call from the token usage reported in the provider's response, and publishes the result to the message context so downstream policies — such as cost-based rate limiting — can act on it.

---

## Features

- Per-request cost calculation for **OpenAI**, **Anthropic**, **Gemini / Vertex AI**, and **Mistral**
- Context-window tiered pricing (above 128k / 200k / 272k tokens)
- Service-tier pricing (`priority`, `flex`, `batch`)
- Prompt caching costs, including Anthropic 5-minute vs 1-hour cache-write TTLs
- Reasoning-token, audio, image, and duration-based (per-second) billing
- Built-in web search / grounding fees
- Anthropic geo-routing and `speed: fast` multipliers
- Pricing loaded from a **remote URL**, a **local file**, or a **bundled default**, with automatic hourly refresh for remote sources

---

## Prerequisites

- Java 21 (JDK)
- Maven 3.6.x or later
- WSO2 API Manager or Synapse-compatible runtime

---

## Building the Project

```bash
mvn clean install
```

> ℹ️ This generates a `.zip` in the `target/` directory containing the mediator JAR, `policy-definition.json` and `artifact.j2`.

---

## How to Use

1. **Unzip the build artifact**

   ```bash
   unzip target/org.wso2.am.policies.mediation.ai.llm-cost-<version>-distribution.zip -d llm-cost
   ```

2. **Copy the mediator JAR**

   ```bash
   cp llm-cost/org.wso2.am.policies.mediation.ai.llm-cost-<version>.jar $APIM_HOME/repository/components/lib/
   ```

3. **Register the policy in the Publisher** using the provided `policy-definition.json` and `artifact.j2`.

4. **Apply the policy to your AI API.**

   > ⚠️ **Attach the policy to BOTH the request and response flows.**
   >
   > The request flow buffers the request payload and URL path; the response flow needs them to read pricing inputs that the provider does not echo back — Anthropic's `speed` flag, `web_search_options.search_context_size`, and the Gemini model name embedded in the URL. If the policy is attached only to the response flow it will still run, but those inputs are unavailable and costs may be **understated**. A warning is logged once per mediator instance when this is detected.

---

## Configuration

| Attribute | Type | Required | Default | Description |
|---|---|---|---|---|
| `pricingUrl` | String | No | *(none)* | HTTP/HTTPS URL to fetch the model pricing JSON from. Refreshed hourly in the background. |
| `pricingFile` | String | No | *(none)* | Path to a local model pricing JSON file. Read once at deployment. An `http(s)` value here is treated as a `pricingUrl`. |
| `exposeCostHeaders` | Boolean | No | `false` | When enabled, also returns the cost to the API consumer as `x-llm-cost` / `x-llm-cost-status` response headers. |

If neither `pricingUrl` nor `pricingFile` is set — or if both fail to load — the mediator falls back to the `model_prices.json` bundled inside the JAR, so it always has a usable pricing database.

### Pricing load and refresh semantics

- **Initial load** happens once at deployment, synchronously, in this order: `pricingUrl` → `pricingFile` → bundled resource. The first source that yields a non-empty map wins.
- **Refresh** applies only when `pricingUrl` is set. It runs every hour on a shared background daemon thread — never on a request thread — so a slow or unreachable pricing endpoint cannot delay API traffic.
- **A failed refresh keeps the previously loaded prices.** It does not fall back to the bundled resource, which would silently replace good remote prices with stale ones.
- Mediators configured with the same source **share one parsed pricing map and one refresh timer**, rather than each holding its own copy.

---

## Output

The mediator publishes two Synapse message-context properties on the response flow:

| Property | Value |
|---|---|
| `x-llm-cost` | Cost in USD, formatted to 10 decimal places (e.g. `0.0001234567`) |
| `x-llm-cost-status` | `calculated` or `not_calculated` |

`x-llm-cost-status` exists to disambiguate a genuine zero cost from a failed calculation — both report `x-llm-cost` as `0.0000000000`. **Downstream policies should check the status before trusting the value.**

A cost of `0` with status `not_calculated` is produced when: the response body is empty or not a JSON object, the pricing database is unavailable, no model name can be determined, the model has no pricing entry, its provider is unsupported, or the response is streamed.

---

## Limitations

### Streaming responses are not supported

Responses with content type `text/event-stream` are detected and reported as `not_calculated`. They are **not** silently mispriced.

The Synapse `Mediator` contract delivers a single fully built message rather than a stream of chunks, so token usage spread across server-sent events cannot be accumulated. Pricing a stream would require a per-chunk extension point that this interface does not expose.

To get cost calculation for an API, disable response streaming on it.

---

## Adding a new provider

1. Implement `ProviderCalculator` — `normalize()` maps the provider's response shape into the shared `Usage` object; `adjust()` applies any provider-specific correction after the generic math (return `baseCost` unchanged if there is none).
2. Register the provider's `provider` value in `PricingCalculator.selectCalculator()`.

No other file needs to change; `PricingCalculator.genericCalculateCost()` is provider-agnostic.
