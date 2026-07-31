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
 * Usage holds the normalized token counts extracted from an LLM response.
 * Every provider calculator maps its raw response fields into this struct.
 */
public class Usage {
    private long promptTokens;
    private long completionTokens;
    private long totalTokens;
    private long inputTokensForTiering;
    private long cachedReadTokens;
    private long cacheWriteTokens;
    private long cacheWrite1hrTokens;
    private long reasoningTokens;
    private long audioInputTokens;
    private long audioOutputTokens;
    private long imageOutputTokens;
    private long cachedAudioInputTokens;
    private double audioInputSeconds;
    private long toolUsePromptTokens;
    private String serviceTier = "";
    private long geminiWebSearchRequests;
    private String inferenceGeo = "";
    private String speed = "";
    private long webSearchRequests;
    private String searchContextSize = "";

    // Getters and Setters
    public long getPromptTokens() { return promptTokens; }
    public void setPromptTokens(long promptTokens) { this.promptTokens = promptTokens; }

    public long getCompletionTokens() { return completionTokens; }
    public void setCompletionTokens(long completionTokens) { this.completionTokens = completionTokens; }

    public long getTotalTokens() { return totalTokens; }
    public void setTotalTokens(long totalTokens) { this.totalTokens = totalTokens; }

    public long getInputTokensForTiering() { return inputTokensForTiering; }
    public void setInputTokensForTiering(long inputTokensForTiering) { this.inputTokensForTiering = inputTokensForTiering; }

    public long getCachedReadTokens() { return cachedReadTokens; }
    public void setCachedReadTokens(long cachedReadTokens) { this.cachedReadTokens = cachedReadTokens; }

    public long getCacheWriteTokens() { return cacheWriteTokens; }
    public void setCacheWriteTokens(long cacheWriteTokens) { this.cacheWriteTokens = cacheWriteTokens; }

    public long getCacheWrite1hrTokens() { return cacheWrite1hrTokens; }
    public void setCacheWrite1hrTokens(long cacheWrite1hrTokens) { this.cacheWrite1hrTokens = cacheWrite1hrTokens; }

    public long getReasoningTokens() { return reasoningTokens; }
    public void setReasoningTokens(long reasoningTokens) { this.reasoningTokens = reasoningTokens; }

    public long getAudioInputTokens() { return audioInputTokens; }
    public void setAudioInputTokens(long audioInputTokens) { this.audioInputTokens = audioInputTokens; }

    public long getAudioOutputTokens() { return audioOutputTokens; }
    public void setAudioOutputTokens(long audioOutputTokens) { this.audioOutputTokens = audioOutputTokens; }

    public long getImageOutputTokens() { return imageOutputTokens; }
    public void setImageOutputTokens(long imageOutputTokens) { this.imageOutputTokens = imageOutputTokens; }

    public long getCachedAudioInputTokens() { return cachedAudioInputTokens; }
    public void setCachedAudioInputTokens(long cachedAudioInputTokens) { this.cachedAudioInputTokens = cachedAudioInputTokens; }

    public double getAudioInputSeconds() { return audioInputSeconds; }
    public void setAudioInputSeconds(double audioInputSeconds) { this.audioInputSeconds = audioInputSeconds; }

    public long getToolUsePromptTokens() { return toolUsePromptTokens; }
    public void setToolUsePromptTokens(long toolUsePromptTokens) { this.toolUsePromptTokens = toolUsePromptTokens; }

    public String getServiceTier() { return serviceTier; }
    public void setServiceTier(String serviceTier) { this.serviceTier = serviceTier != null ? serviceTier : ""; }

    public long getGeminiWebSearchRequests() { return geminiWebSearchRequests; }
    public void setGeminiWebSearchRequests(long geminiWebSearchRequests) { this.geminiWebSearchRequests = geminiWebSearchRequests; }

    public String getInferenceGeo() { return inferenceGeo; }
    public void setInferenceGeo(String inferenceGeo) { this.inferenceGeo = inferenceGeo != null ? inferenceGeo : ""; }

    public String getSpeed() { return speed; }
    public void setSpeed(String speed) { this.speed = speed != null ? speed : ""; }

    public long getWebSearchRequests() { return webSearchRequests; }
    public void setWebSearchRequests(long webSearchRequests) { this.webSearchRequests = webSearchRequests; }

    public String getSearchContextSize() { return searchContextSize; }
    public void setSearchContextSize(String searchContextSize) { this.searchContextSize = searchContextSize != null ? searchContextSize : ""; }
}
