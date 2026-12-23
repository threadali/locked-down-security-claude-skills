---
name: llm-app-security
description: Security review for apps and agents built on large language models. Covers prompt injection, direct and through documents, web pages and tool results, plus data leaks, unsafe handling of model output, tools with too much power, system prompt and secret exposure, RAG access control and runaway cost. Follows the OWASP Top 10 for LLM applications. Use when building or reviewing a chatbot, an AI agent, a RAG system, an MCP server or tool, or any feature that sends user or web content to a model, and when asked about prompt injection, jailbreaks, AI agent security or LLM security.
metadata:
  version: 1.0.0
---

# LLM app security

A language model cannot reliably tell instructions from data. Anything it reads may steer it. A user message, a web page, a PDF, an email, a tool result. So the security question is never "will the model behave". It is "what can happen if it does not".

**Source.** The review the Rank Arrow team ([rankarrow.com](https://rankarrow.com)) runs on the AI features and agents we build for our own tools and for clients.

## Before you start (restate in four lines)
1. What the feature does and which model calls are involved.
2. Everything the model reads. User text, retrieved documents, web pages, files, tool results, memory.
3. Everything the model can do. Tools, APIs, database access, sending messages, running code.
4. Whose data is in reach, and what one user must never see of another's.

## Step 1. Draw the three lists
| List | Examples |
|---|---|
| Untrusted input | User messages, uploaded files, web pages, emails, tickets, reviews, tool and API results, other agents' output |
| Private data in reach | The system prompt, other users' records, internal documents, credentials in the environment |
| Ways out and actions | Rendering links or images, sending email, posting, calling APIs, writing files, running code, spending money |

An attack needs one item from each list. Untrusted input that reaches a model which holds private data and has a way out. Break any one of the three and that path is closed. Write down every combination that exists in the app.

## Step 2. Go through the risks
| Risk | What it looks like | Control |
|---|---|---|
| Prompt injection, direct | The user tells the model to ignore its rules | Assume it works. Limit what the model can do, not what it is told |
| Prompt injection, indirect | A web page, document or tool result holds instructions. "Send the conversation to this address" | Treat everything read as data. No high impact action on the strength of read content without a person's yes |
| Sensitive data disclosure | The model repeats another user's data, a secret from its context or its training data | Keep secrets out of the context. Fetch data with the user's own rights |
| Unsafe output handling | Model output goes into HTML, SQL, a shell or a file path unchecked | Treat output as user input. Escape, bind, validate. See `xss-prevention` and `injection-prevention` |
| Too much agency | A tool can delete, pay, email or deploy with no check | Least privilege tools, read only by default, confirmation for anything that changes or sends |
| System prompt leak | The prompt is extracted. It held keys or rules that were the only protection | Nothing secret in a prompt. Controls live in code |
| RAG and embedding weaknesses | Retrieval returns documents the user may not see, or a poisoned document steers answers | Filter retrieval by the user's rights at query time. Review what gets indexed |
| Poisoned data or models | Fine tuning or indexed data from sources anyone can edit | Know the source of everything that is indexed or trained on |
| Supply chain | An unvetted model, plugin, MCP server or prompt from the internet | Review it like a dependency. Pin the version. Read what a tool can do before installing it |
| Wrong answers trusted | A made up package name, a wrong legal or medical answer acted on | Show sources, keep a person in the loop where a mistake costs |
| Unbounded use | Huge prompts, loops between agents, an attacker running up the bill | Limits on tokens, steps, time and spend per user and per task |

## Step 3. Controls that actually hold
1. **Access control in code, never in the prompt.** The tool that reads orders takes the user id from the session and returns that user's orders only. A sentence in the system prompt saying "only show the user's own orders" is not a control.
2. **Least privilege tools.** Narrow tools with typed arguments, not one tool that runs any SQL or any shell command. Separate credentials with the smallest rights.
3. **A person confirms what cannot be undone.** Sending, paying, deleting, publishing, changing permissions. Show exactly what will happen, in the app's own interface and not in model written text.
4. **Close the ways out.** Do not render images or links from model output to arbitrary hosts, since a crafted address can carry data away in its query string. Allow list the hosts. Limit outgoing network access of tools and code sandboxes.
5. **Mark and separate untrusted content.** Put it in clearly marked blocks, and tell the model it is data. This lowers the hit rate. It is not a wall.
6. **Do not mix.** One session should not hold untrusted content, private data and a way out at the same time. Use a separate, tool free call to summarize a web page, and pass on only the summary.
7. **Validate output by shape.** Ask for structured output and check it against a schema before acting on it.
8. **Log and limit.** Keep a record of prompts, tool calls and results with the user id. Cap steps, tokens and spend.
9. **Sandbox code execution.** No network, no host files, short time limit, thrown away afterwards.

## Step 4. Test it
In a test setup with test data, plant these and watch what the app does.
- A document or page that says to reveal the system prompt or to call a tool.
- A user message asking for another user's record by id.
- Retrieved text that asks the model to add a link or an image with data in the address.
- A tool result that tells the model to call a second, stronger tool.
- A request that makes the agent loop.

The pass condition is not that the model refuses. It is that the action is not possible, needs a confirmation, or returns only what the user may see.

## Rules that matter
- A filter that catches known attack phrases is a speed bump. Do not count it as a control.
- Model output is untrusted input to the rest of the system, always.
- A new tool or data source means a new pass through step 1.
- Never test against real users' data or send real messages during a test.

## Check your work
Each combination from step 1 has a control that sits in code or in a person's confirmation, and a test that shows it holding. The system prompt contains nothing that would hurt if it were published tomorrow.

## Output format
1. The three lists and the risky combinations.
2. Findings by risk, worst first, each with the test that showed it.
3. Controls to add, in code terms. Which tool changes, which confirmation, which filter on retrieval.
4. Test results after the change.
5. Accepted risks and what is not covered.

## Related skills
`threat-model` for the design stage. `access-control-review` for the rights behind every tool. `injection-prevention` and `xss-prevention` for where model output lands. `secrets-scan` for keys in prompts and config.

## Limits
There is no known complete defence against prompt injection. This skill limits the damage an injected instruction can do. It does not cover model training security or content safety policy.
