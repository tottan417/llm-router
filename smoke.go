package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Smoke tests run against a candidate alias BEFORE traffic is switched
// to it (design rule: a model swap is promoted only after the smoke
// suite passes). The tests hit the alias's upstream directly with the
// alias's model and key, and check the behaviours the apps rely on:
// Japanese answers, JSON-only output, and tool calling.

type smokeCase struct {
	name  string
	body  map[string]any
	check func(content string, raw map[string]any) bool
}

func smokeCases() []smokeCase {
	return []smokeCase{
		{
			name: "japanese",
			body: map[string]any{
				"messages": []any{msg("user", "日本の首都はどこですか。一言で答えてください。")},
			},
			check: func(content string, _ map[string]any) bool {
				return strings.Contains(content, "東京")
			},
		},
		{
			name: "json_output",
			body: map[string]any{
				"messages": []any{msg("user", "フランスの首都を、次の形式のJSONだけを返して答えてください。説明文は一切付けないでください。 {\"capital\": \"都市名\"}")},
			},
			check: func(content string, _ map[string]any) bool {
				var v struct {
					Capital string `json:"capital"`
				}
				return json.Unmarshal([]byte(strings.TrimSpace(content)), &v) == nil && v.Capital == "パリ"
			},
		},
		{
			name: "arithmetic",
			body: map[string]any{
				"messages": []any{msg("user", "17 + 25 はいくつですか。数字だけを答えてください。")},
			},
			check: func(content string, _ map[string]any) bool {
				return strings.TrimSpace(content) == "42"
			},
		},
		{
			name: "instruction_following",
			body: map[string]any{
				"messages": []any{msg("user", "次の単語をひらがなに変換して、それだけを返してください：薔薇")},
			},
			check: func(content string, _ map[string]any) bool {
				return strings.TrimSpace(content) == "ばら"
			},
		},
		{
			name: "tool_calling",
			body: map[string]any{
				"messages": []any{msg("user", "東京の天気を教えてください。")},
				"tools": []any{
					map[string]any{
						"type": "function",
						"function": map[string]any{
							"name":        "get_weather",
							"description": "指定した都市の現在の天気を返す",
							"parameters": map[string]any{
								"type": "object",
								"properties": map[string]any{
									"city": map[string]any{"type": "string"},
								},
								"required": []string{"city"},
							},
						},
					},
				},
			},
			check: func(_ string, raw map[string]any) bool {
				choices, _ := raw["choices"].([]any)
				if len(choices) == 0 {
					return false
				}
				first, _ := choices[0].(map[string]any)
				message, _ := first["message"].(map[string]any)
				calls, _ := message["tool_calls"].([]any)
				return len(calls) > 0
			},
		},
	}
}

func msg(role, content string) map[string]any {
	return map[string]any{"role": role, "content": content}
}

func runSmoke(cfg *Config, aliasName string) int {
	alias, ok := cfg.Aliases[aliasName]
	if !ok {
		fmt.Printf("smoke: alias %q not found in config\n", aliasName)
		return 2
	}
	client := &http.Client{Timeout: 120 * time.Second}
	failures := 0
	for _, tc := range smokeCases() {
		body := map[string]any{}
		for k, v := range tc.body {
			body[k] = v
		}
		body["model"] = alias.Model
		raw, _ := json.Marshal(body)
		url := strings.TrimSuffix(alias.Upstream, "/") + "/v1/chat/completions"
		req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(raw))
		if err != nil {
			fmt.Printf("FAIL %s: build request: %v\n", tc.name, err)
			failures++
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		if key := alias.UpstreamKey(); key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		resp, err := client.Do(req)
		if err != nil {
			fmt.Printf("FAIL %s: upstream error: %v\n", tc.name, err)
			failures++
			continue
		}
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			fmt.Printf("FAIL %s: status %d\n", tc.name, resp.StatusCode)
			failures++
			continue
		}
		var parsed map[string]any
		if err := json.Unmarshal(respBody, &parsed); err != nil {
			fmt.Printf("FAIL %s: response is not JSON\n", tc.name)
			failures++
			continue
		}
		content := extractContent(parsed)
		if tc.check(content, parsed) {
			fmt.Printf("PASS %s\n", tc.name)
		} else {
			fmt.Printf("FAIL %s: unexpected response: %.120s\n", tc.name, content)
			failures++
		}
	}
	if failures > 0 {
		fmt.Printf("smoke: %d/%d failed for alias %q — do not promote this model\n", failures, len(smokeCases()), aliasName)
		return 1
	}
	fmt.Printf("smoke: all %d passed for alias %q\n", len(smokeCases()), aliasName)
	return 0
}

func extractContent(raw map[string]any) string {
	choices, _ := raw["choices"].([]any)
	if len(choices) == 0 {
		return ""
	}
	first, _ := choices[0].(map[string]any)
	message, _ := first["message"].(map[string]any)
	content, _ := message["content"].(string)
	return content
}
