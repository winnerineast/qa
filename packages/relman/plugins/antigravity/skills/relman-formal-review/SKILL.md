---
name: relman-formal-review
description: >-
  Use this skill when the person asks to run a formal code review of a function,
  drive a ReleaseManager formal review run step by step, or answer a formal review
  packet in chat. Uses the relman_formal_run_start, relman_formal_status, and
  relman_formal_decide MCP tools. The review is text only.
---

# Formal Code Review Run (/formal-review)

Drive one formal review run through MCP. Each step is one text packet. The person answers each packet in chat.

## Who decides

- The reviewer is a named person. Reviewer identity is self-declared and not authenticated.
- Ask the person for their name before the first decision call. Pass the name exactly as they typed it.
- Never fill in the `reviewer` field yourself. Never reuse a name from earlier in the conversation without asking.

## Steps

1. Start the run with `relman_formal_run_start` (`target` and `candidates`). Show the returned packet to the person as it is.
2. Ask the person for their name and for their decision on this step. Do not summarize the packet.
3. Only after the person answers in chat with a decision, call `relman_formal_decide` with:
   - `run`, `step`, and `decision` from the packet's next-call line;
   - `reviewer`: the name the person gave;
   - `selected`, `reason`, or `override_mismatch`, only when the person asked for them;
   - `packet_hash`: the `packet_sha256` value from the packet the person saw.
4. If the decide tool returns an error, report the error and show the packet again. Do not retry with a different reviewer name.
5. If the decide tool returns success, show the next packet as it is, then repeat from step 2. Stop when it says all five steps are decided.
6. To resume a run, call `relman_formal_status` with the run identifier, and show the packet it returns.

## Rules

- If the person has not answered, stop. Report that the run is waiting at that step, and give the run identifier and the step name. Do not decide on their behalf.
- Never claim a step is approved unless `relman_formal_decide` returned success for it.
- Never compute `packet_hash` yourself. Copy it from the packet text, or call `relman_formal_status` again to get it.
- Do not edit the packet text, and do not add reviewer names that the person did not type.
