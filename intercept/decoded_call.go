package intercept

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
)

// This file builds the one decoded view of a tool call that every
// command-authorization control shares: the regex / substring deny rules (H-1,
// ruleMatches), the argv deny/ask rules (H-2, H-3, argvCompoundMatches) and the
// HTTP mutation classifier (H-4, ClassifyHTTPAction). Routing all of them through
// the same decoding guarantees a control that holds for Bash also holds for
// shell_open, Monitor, shell_send and ExecuteExtraTool-wrapped calls, and that
// each sees the command text the program actually receives rather than its JSON
// encoding.

// commandCarryingTools maps a command-carrying built-in tool to the input field
// holding the shell command it runs. ExecuteExtraTool is unwrapped to its inner
// tool first (see toolCommand).
var commandCarryingTools = map[string]string{
	"Bash":       "command",
	"shell_open": "command",
	"Monitor":    "command",
	"shell_send": "text",
}

// toolCommand returns the shell command a tool call will run and whether the
// (effective) tool is command-carrying. ExecuteExtraTool is unwrapped to its
// inner tool so a rule reaches a command dispatched through it. The command is
// decoded exactly as the tool decodes its own input (case-insensitive keys,
// last duplicate wins), so the gate reads the value the program receives.
//
// carries is true for every command-carrying tool even when no command could be
// decoded (missing field, empty, or malformed envelope); callers that must fail
// closed treat an empty command as "nothing runs" (no match) and a present but
// unparsable command as a match.
func toolCommand(toolName string, input []byte) (command string, carries bool) {
	if toolName == executeExtraTool {
		var in struct {
			ToolName string          `json:"tool_name"`
			Params   json.RawMessage `json:"params"`
		}
		if json.Unmarshal(input, &in) == nil && in.ToolName != "" && in.ToolName != executeExtraTool {
			toolName, input = in.ToolName, in.Params
		}
	}
	field, ok := commandCarryingTools[toolName]
	if !ok {
		return "", false
	}
	d := declaredFields(input)
	if field == "text" {
		return d.Text, true
	}
	return d.Command, true
}

// decodedCommandText returns the newline-joined decoded string VALUES of a tool
// input, with JSON escaping removed. It is the subject the regex / substring
// rules match so a command on line 2+ of a multi-line script is no longer hidden
// behind a JSON "\n" escape (and other JSON escapes no longer split a word).
// Object keys are excluded so a key name cannot be mistaken for command text;
// document order is preserved so a rule that spans fields is deterministic.
// On a malformed envelope it returns "" and the caller falls back to the raw
// bytes.
func decodedCommandText(input []byte) string {
	if len(input) == 0 {
		return ""
	}
	dec := json.NewDecoder(bytes.NewReader(input))
	var values []string
	// A stack of containers: isObj marks an object (whose tokens alternate
	// key,value); wantKey marks that the next scalar token in an object is a key.
	var stack []jsonFrame
	emit := func(tok json.Token) {
		top := len(stack) - 1
		if top >= 0 && stack[top].isObj {
			if stack[top].wantKey {
				stack[top].wantKey = false // this scalar is a key: skip it
				return
			}
			stack[top].wantKey = true // consumed a value; next scalar is a key
		}
		if s, ok := tok.(string); ok {
			values = append(values, s)
		}
	}
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "" // malformed; caller falls back to raw bytes
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{':
				consumeValueSlot(stack)
				stack = append(stack, jsonFrame{isObj: true, wantKey: true})
			case '[':
				consumeValueSlot(stack)
				stack = append(stack, jsonFrame{})
			case '}', ']':
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
			}
			continue
		}
		emit(tok)
	}
	return strings.Join(values, "\n")
}

// jsonFrame tracks one open JSON container while decodedCommandText walks the
// token stream.
type jsonFrame struct{ isObj, wantKey bool }

// consumeValueSlot marks that an opening container occupies the current value
// slot of its parent object, so the token after the container closes is read as
// the next key.
func consumeValueSlot(stack []jsonFrame) {
	top := len(stack) - 1
	if top >= 0 && stack[top].isObj && !stack[top].wantKey {
		stack[top].wantKey = true
	}
}
