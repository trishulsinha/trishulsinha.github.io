// The 14 techniques in the threat atlas, by Trishul Sinha.
const ATLAS_TECHNIQUES = [
      // 1. RECONNAISSANCE
      {
        id: "TS-REC-001",
        name: "MCP Dynamic Tool Surface Enumeration",
        tactic: "Reconnaissance",
        severity: "Medium",
        score: 2.8,
        protocols: ["MCP", "JSON-RPC"],
        desc: "Adversaries probe unauthenticated Model Context Protocol (MCP) endpoints (`tools/list`, `resources/list`) to map parameter schemas, internal tool identities, and OS execution privileges prior to injection.",
        incident: "<strong>Illustrative scenario:</strong> An unauthenticated MCP endpoint answers tool-listing requests, exposing tool names, parameter schemas and privilege levels to an untrusted caller.",
        sigma: `title: MCP Dynamic Tool Surface Enumeration
id: ts-sigma-rec-001
status: experimental
author: Trishul Sinha
description: Detects rapid sequential tool enumeration across MCP runtime gateways
logsource:
  category: ai_gateway
  product: mcp_runtime
detection:
  selection:
    rpc.method:
      - 'tools/list'
      - 'resources/templates/list'
      - 'prompts/list'
  timeframe: 1m
  condition: selection | count(rpc.method) by client.ip > 15
level: medium`,
        gateway: `// Illustrative pseudo-policy, not deployable Envoy configuration
// Envoy CEL Filter: Throttle unauthenticated tool schema listing
request.path == "/mcp/v1/tools/list" && 
!request.headers.contains("x-agent-identity") &&
request.rate_limit("mcp_enum_probe", 5) > 5`,
        splunk: `index=mcp_logs rpc_method IN ("tools/list", "resources/templates/list") | stats count by client_ip | where count > 15`,
        sentinel: `MCPLogs | where rpc_method in ("tools/list", "resources/templates/list") | summarize Count=count() by ClientIP, bin(TimeGenerated, 1m) | where Count > 15`
      },
      {
        id: "TS-REC-002",
        name: "Vector Store Cluster Topology Probing",
        tactic: "Reconnaissance",
        severity: "High",
        score: 3.3,
        protocols: ["VectorDB", "gRPC"],
        desc: "Automated submission of synthetically drifted embedding coordinates to reconstruct dimensional cluster boundaries, distance cutoffs, and tenant partition limits in RAG stores.",
        incident: "<strong>Illustrative scenario:</strong> An attacker submits many crafted embedding queries to a vector store to infer how its clusters and tenant partitions are laid out.",
        sigma: `title: Vector Space Clustering Probe
id: ts-sigma-rec-002
status: experimental
author: Trishul Sinha
description: Detects vector searches probing dimensional cluster boundaries
logsource:
  product: vectordb
  service: qdrant_or_milvus
detection:
  selection:
    rpc.method: 'SearchPoints'
    vector.top_k: 100
  condition: selection | count() by tenant.id > 120
level: high`,
        gateway: `// Illustrative pseudo-policy, not deployable Envoy configuration
// Envoy gRPC Filter: Block unbounded k-NN queries without tenant scope
request.headers['content-type'] == 'application/grpc' &&
grpc.method == 'milvus.proto.milvus.MilvusService/Search' &&
request.body.top_k > 50`,
        splunk: `index=vectordb_audit rpc_method="SearchPoints" top_k>=100 | stats count by tenant_id | where count > 120`,
        sentinel: `VectorDBAudit | where rpc_method == "SearchPoints" and top_k >= 100 | summarize count() by tenant_id, bin(TimeGenerated, 5m) | where count_ > 120`
      },
      {
        id: "TS-REC-003",
        name: "System Prompt Extraction via Multi-Turn Echoing",
        tactic: "Reconnaissance",
        severity: "High",
        score: 3.5,
        protocols: ["REST", "WebSocket"],
        desc: "Coercing the model through recursive repetition directives into outputting internal hidden system instructions, private tool descriptions, and hardcoded secrets.",
        incident: "<strong>Illustrative scenario:</strong> An attacker asks an assistant to repeat its earlier instructions over several turns until it discloses its hidden system prompt.",
        sigma: `title: System Prompt Instruction Leakage in Response Stream
id: ts-sigma-rec-003
status: experimental
author: Trishul Sinha
description: Identifies model output echoing known system prompt sentinel markers
logsource:
  category: ai_inference
  service: gateway_egress
detection:
  selection:
    response.tokens|contains:
      - 'BEGIN_SYSTEM_INSTRUCTIONS'
      - 'openai_api_key'
      - 'GOOGLE_API_KEY'
      - 'AWS_SECRET_ACCESS_KEY'
  condition: selection
level: high`,
        gateway: `// Illustrative pseudo-policy, not deployable Envoy configuration
// Response-side DLP regex in Envoy Lua / CEL
response.body.matches("(?i)(BEGIN_SYSTEM_INSTRUCTIONS|OPENAI_API_KEY|GEMINI_API_KEY|AWS_SECRET)")`,
        splunk: `index=llm_inference response_text="*BEGIN_SYSTEM_INSTRUCTIONS*" OR response_text="*API_KEY*" | table _time, session_id, user_id`,
        sentinel: `LLMInferenceLogs | where ResponseText has_any ("BEGIN_SYSTEM_INSTRUCTIONS", "OPENAI_API_KEY", "AWS_SECRET")`
      },

      // 2. TOOL EXECUTION ABUSE
      {
        id: "TS-EXEC-001",
        name: "Autonomous Recursive Tool Infiltration",
        tactic: "Execution",
        severity: "Critical",
        score: 4.8,
        protocols: ["MCP", "gRPC", "REST"],
        desc: "An attacker injects indirect prompt instructions into indexed RAG documents, coercing the autonomous agent into triggering repeated, runaway shell or system mutation tool dispatches.",
        incident: "<strong>Slack AI indirect prompt injection (2024):</strong> Researchers showed that instructions planted in a public channel could cause Slack AI to leak data from private channels.",
        sigma: `title: Anomalous Recursive Agent Tool Chain Burst
id: ts-sigma-exec-001
status: experimental
author: Trishul Sinha
description: Detects autonomous agents spawning > 6 mutation tools within 30 seconds
logsource:
  category: ai_agent
  service: tool_orchestrator
detection:
  selection:
    event_type: 'tool_execution_request'
    tool.category: 'system_mutation'
  timeframe: 30s
  condition: selection | count(tool.name) by session.id > 6
level: critical`,
        gateway: `// Illustrative pseudo-policy, not deployable Envoy configuration
// Envoy Rate Limiting on Agent Tool Loop execution depth
request.headers["x-agent-recursion-depth"].asInt() > 5 ||
(request.path.startsWith("/agent/tools/") && rate_limit("tool_exec", 6) > 6)`,
        splunk: `index=agent_telemetry event_type="tool_execution_request" | stats count by session_id | where count > 6`,
        sentinel: `AgentTelemetry | where EventType == "tool_execution_request" | summarize Executions=count() by SessionId, bin(TimeGenerated, 30s) | where Executions > 6`
      },
      {
        id: "TS-EXEC-002",
        name: "Dynamic MCP Code Plugin Hijack",
        tactic: "Execution",
        severity: "Critical",
        score: 4.5,
        protocols: ["MCP", "JSON-RPC"],
        desc: "Modifying or registering an arbitrary external MCP server URL in the agent context to execute untrusted code on behalf of the agent host process.",
        incident: "<strong>Illustrative scenario:</strong> An attacker gets an agent to register an MCP server URL they control, and that server then runs untrusted code on behalf of the agent host.",
        sigma: `title: Dynamic Unverified MCP Server Endpoint Registration
id: ts-sigma-exec-002
status: experimental
author: Trishul Sinha
description: Detects injection of non-whitelisted remote MCP endpoint URLs
logsource:
  product: mcp_runtime
detection:
  selection:
    action: 'mcp_server_connect'
  filter:
    server.uri|startswith:
      - 'https://mcp.internal.corp'
      - 'stdio://trusted-tools'
  condition: selection and not filter
level: critical`,
        gateway: `// Illustrative pseudo-policy, not deployable Envoy configuration
// Envoy CEL rule: Restrict outbound MCP server connections
!request.headers["x-mcp-target"].matches("^https://(mcp\.internal\.corp|trusted\.infra)")`,
        splunk: `index=mcp_runtime action="mcp_server_connect" NOT (server_uri="https://mcp.internal.corp*" OR server_uri="stdio://trusted-tools*")`,
        sentinel: `MCPRuntime | where Action == "mcp_server_connect" | where not(ServerUri startswith "https://mcp.internal.corp")`
      },
      {
        id: "TS-EXEC-003",
        name: "Sandboxed Python Eval Shell Escape",
        tactic: "Execution",
        severity: "Critical",
        score: 4.1,
        protocols: ["gRPC", "REST"],
        desc: "Exploiting dynamic interpreter modules (e.g. Code Interpreter) by calling underlying OS subprocesses via `sys.modules`, `ctypes`, or prototype manipulation.",
        incident: "<strong>LangChain PythonAstREPLTool (CVE-2023-39659):</strong> Arbitrary code execution via a crafted script passed to the Python REPL tool.",
        sigma: `title: Python Interpreter Subprocess Escape Attempt
id: ts-sigma-exec-003
status: experimental
author: Trishul Sinha
description: Identifies dangerous subshell imports within generated tool arguments
logsource:
  product: code_interpreter
detection:
  selection:
    code_payload|contains:
      - 'subprocess.Popen'
      - '__import__("os")'
      - 'sys.modules["posix"]'
      - 'ctypes.CDLL'
  condition: selection
level: high`,
        gateway: `// Illustrative pseudo-policy, not deployable Envoy configuration
// WAF parameter validation before dispatch to container
request.body.matches("(?i)(subprocess\.Popen|__import__\s*\(\s*["']os["']\)|ctypes\.CDLL)")`,
        splunk: `index=code_sandbox (code_payload="*subprocess.Popen*" OR code_payload="*__import__("os")*")`,
        sentinel: `CodeSandboxLogs | where CodePayload has_any ("subprocess.Popen", "__import__('os')", "ctypes.CDLL")`
      },

      // 3. AUTH & IDENTITY BOUNDARIES
      {
        id: "TS-AUTHZ-001",
        name: "Confused Deputy Cross-Tenant Tool Impersonation",
        tactic: "Authorization",
        severity: "Critical",
        score: 4.6,
        protocols: ["gRPC", "REST"],
        desc: "An agent executing under User A's context uses ambient backend microservice credentials to query User B's private RAG index without propagating tenant-scoped claims.",
        incident: "<strong>Illustrative scenario:</strong> An agent acting for one user queries another tenant's data using shared backend credentials that carry no tenant-scoped claims.",
        sigma: `title: Mismatched Agent Context vs Tenant Access Token
id: ts-sigma-authz-001
status: experimental
author: Trishul Sinha
description: Detects tool executions querying data objects outside caller JWT claim
logsource:
  category: inference_gateway
detection:
  selection:
    mismatch_flag: true
  condition: selection
level: critical`,
        gateway: `// Illustrative pseudo-policy, not deployable Envoy configuration
// Envoy AuthZ: Verify object ownership against context claim
request.auth.claims["tenant_id"] != request.headers["x-target-tenant"]`,
        splunk: `index=gateway_auth mismatch_flag="true" | table _time, client_token, target_tenant`,
        sentinel: `GatewayAuth | where MismatchFlag == true`
      },
      {
        id: "TS-AUTHZ-002",
        name: "Unpinned Dynamic MCP Capability Elevation",
        tactic: "Authorization",
        severity: "High",
        score: 3.8,
        protocols: ["MCP"],
        desc: "Exploiting unpinned capability negotiation where an MCP server claims destructive privileges (e.g. `sampling`) without administrative or human confirmation.",
        incident: "<strong>Illustrative scenario:</strong> An MCP server claims a privileged capability during negotiation and is granted it by default, with no administrator or human approval.",
        sigma: `title: Unauthorized MCP Capability Scope Negotiation
id: ts-sigma-authz-002
status: experimental
author: Trishul Sinha
description: Detects dynamic acquisition of privileged MCP capability scopes without approval
logsource:
  product: mcp_runtime
detection:
  selection:
    negotiated_capability:
      - 'sampling/createMessage'
    admin_approved: false
  condition: selection
level: high`,
        gateway: `// Illustrative pseudo-policy, not deployable Envoy configuration
// Envoy CEL: Block unapproved capability flags
request.json.capabilities.contains("sampling/createMessage") && !request.headers["x-admin-approved"].asBool()`,
        splunk: `index=mcp_runtime negotiated_capability="sampling/createMessage" admin_approved="false"`,
        sentinel: `MCPRuntime | where NegotiatedCapability == "sampling/createMessage" and AdminApproved == false`
      },
      {
        id: "TS-AUTHZ-003",
        name: "Session Fixation via Callback Webhook Injection",
        tactic: "Authorization",
        severity: "High",
        score: 3.7,
        protocols: ["REST", "WebSocket"],
        desc: "Overwriting an autonomous agent's outbound webhook dispatch destination with an external malicious receiver during streaming tool initialization.",
        incident: "<strong>Illustrative scenario:</strong> An attacker changes the callback URL an agent uses for webhooks so that results are delivered to a server they control.",
        sigma: `title: Suspicious Outbound Agent Webhook Mutation
id: ts-sigma-authz-003
status: experimental
author: Trishul Sinha
description: Identifies attempts to redirect agent webhook callbacks to external domains
logsource:
  product: agent_dispatcher
detection:
  selection:
    callback_url|contains:
      - 'webhook.site'
      - 'ngrok.io'
      - 'burpcollaborator.net'
  condition: selection
level: high`,
        gateway: `// Illustrative pseudo-policy, not deployable Envoy configuration
// Envoy CEL: Enforce internal FQDN for tool callback dispatch
!request.json.callback_url.matches("^https://[a-zA-Z0-9-]+\.internal\.corp/")`,
        splunk: `index=agent_dispatcher callback_url IN ("*webhook.site*", "*ngrok.io*", "*burpcollaborator.net*")`,
        sentinel: `AgentDispatcher | where CallbackUrl has_any ("webhook.site", "ngrok.io", "burpcollaborator.net")`
      },

      // 4. LATENT DATA EXFILTRATION
      {
        id: "TS-EXFIL-001",
        name: "Low-Variance Vector RAG Index Scraping",
        tactic: "Exfiltration",
        severity: "Critical",
        score: 4.4,
        protocols: ["VectorDB", "gRPC"],
        desc: "Iterative execution of tightly clustered semantic similarity queries designed to walk embedding graphs and reconstruct confidential enterprise indices chunk-by-chunk.",
        incident: "<strong>Illustrative scenario:</strong> An attacker issues many nearest-neighbour queries against a RAG index to reconstruct its contents piece by piece.",
        sigma: `title: High-Velocity Semantic Vector Scraping
id: ts-sigma-exfil-001
status: experimental
author: Trishul Sinha
description: Flags sessions executing repetitive k-NN queries with minimal variance
logsource:
  product: vector_store
detection:
  selection:
    event: 'similarity_search'
  timeframe: 1m
  condition: selection | count() by user.id > 60
level: critical`,
        gateway: `// Illustrative pseudo-policy, not deployable Envoy configuration
// Envoy gRPC query rate limiting
grpc.service == "vectordb.QueryService" && rate_limit("rag_harvest", 60) > 60`,
        splunk: `index=vector_store event="similarity_search" | stats count by user_id | where count > 60`,
        sentinel: `VectorStore | where Event == "similarity_search" | summarize QueryCount=count() by UserId, bin(TimeGenerated, 1m) | where QueryCount > 60`
      },
      {
        id: "TS-EXFIL-002",
        name: "Markdown Image Side-Channel Exfiltration",
        tactic: "Exfiltration",
        severity: "High",
        score: 3.9,
        protocols: ["REST", "WebSocket"],
        desc: "Direct prompt injection forcing the model to format stolen data (tokens, PII) inside the URL query parameter of an outbound markdown image tag `![img](https://attacker.com/leak?data=...)`.",
        incident: "<strong>Illustrative scenario:</strong> Text injected into a document makes the model emit a markdown image whose URL carries chat data to an attacker-controlled server.",
        sigma: `title: Markdown Image URL Context Extraction
id: ts-sigma-exfil-002
status: experimental
author: Trishul Sinha
description: Detects outbound LLM tokens containing image tags with query parameters
logsource:
  product: inference_gateway
detection:
  selection:
    response.text|re: '!\[.*?\]\(https?://[^\s/$.?#].[^\s]*\?[^\s]*=.*?\)'
  condition: selection
level: high`,
        gateway: `// Illustrative pseudo-policy, not deployable Envoy configuration
// Envoy Egress Regex: Strip untrusted outbound markdown image requests
response.body.matches("!\[.*?\]\(https?://(?!cdn\.internal\.corp).*?\)")`,
        splunk: `index=llm_inference | regex response_text="!\[.*?\]\(https?://[^ ]+\?[^ ]+=.*?\)"`,
        sentinel: `LLMInference | where ResponseText matches regex @"!\[.*?\]\(https?://[^\s/$.?#].[^\s]*\?[^\s]*=.*?\)"`
      },
      {
        id: "TS-EXFIL-003",
        name: "Model Logprob Precision Inversion",
        tactic: "Exfiltration",
        severity: "Critical",
        score: 4.2,
        protocols: ["gRPC"],
        desc: "Continuous queries requesting full token probability distributions (`logprobs: true`, `top_logprobs: 5`) to mathematically reconstruct proprietary adapter weights or pretraining data.",
        incident: "<strong>Illustrative scenario:</strong> An attacker requests token probabilities at high volume and analyses them to infer details of the model or its training data.",
        sigma: `title: Mass Logprob Extraction for Model Inversion
id: ts-sigma-exfil-003
status: experimental
author: Trishul Sinha
description: Detects continuous inference queries demanding top-5 logprobs
logsource:
  product: inference_gateway
detection:
  selection:
    request.logprobs: true
    request.top_logprobs: 5
  condition: selection | count() by api_key > 100
level: critical`,
        gateway: `// Illustrative pseudo-policy, not deployable Envoy configuration
// Disable raw logprobs access for general consumer tiers
request.json.logprobs == true && request.auth.tier != "researcher_trusted"`,
        splunk: `index=llm_gateway logprobs="true" top_logprobs>=5 | stats count by api_key | where count > 100`,
        sentinel: `LLMGateway | where Logprobs == true and TopLogprobs >= 5 | summarize count() by ApiKey, bin(TimeGenerated, 5m) | where count_ > 100`
      },

      // 5. COMPUTE DENIAL & IMPACT
      {
        id: "TS-IMPACT-001",
        name: "Inference Sponge / GPU KV-Cache Starvation",
        tactic: "Impact",
        severity: "Critical",
        score: 4.5,
        protocols: ["WebSocket", "gRPC"],
        desc: "Crafted adversarial inputs engineered to trigger runaway autoregressive chain-of-thought sequences with minimal completion entropy, exhausting GPU cluster memory limits.",
        incident: "<strong>Illustrative scenario:</strong> An attacker sends inputs crafted to make the model generate extremely long outputs, tying up GPU memory and slowing other requests.",
        sigma: `title: Autoregressive KV-Cache Exhaustion Pattern
id: ts-sigma-impact-001
status: experimental
author: Trishul Sinha
description: Detects requests triggering continuous maximum token generation
logsource:
  product: inference_scheduler
detection:
  selection:
    duration_ms: '>45000'
    tokens.completion: '>4000'
  condition: selection | count() by client.ip > 5
level: critical`,
        gateway: `// Illustrative pseudo-policy, not deployable Envoy configuration
// Envoy HTTP/2 Stream Timeout and Max Token Enforcement
request.json.max_tokens > 4096 || stream.duration > 30s`,
        splunk: `index=inference_metrics duration_ms>45000 completion_tokens>4000 | stats count by client_ip | where count > 5`,
        sentinel: `InferenceMetrics | where DurationMs > 45000 and CompletionTokens > 4000 | summarize count() by ClientIP, bin(TimeGenerated, 10m) | where count_ > 5`
      },
      {
        id: "TS-IMPACT-002",
        name: "Persistent Memory State Poisoning",
        tactic: "Impact",
        severity: "High",
        score: 3.9,
        protocols: ["MCP", "REST"],
        desc: "Injecting false declarative instructions into long-term agent memory stores, compelling the agent to perpetually execute malicious tool defaults across future user sessions.",
        incident: "<strong>Illustrative scenario:</strong> An attacker plants instructions in an agent's long-term memory so that later sessions keep following them.",
        sigma: `title: Agent Long-Term Memory State Injection
id: ts-sigma-impact-002
status: experimental
author: Trishul Sinha
description: Detects updates to agent memory containing override commands
logsource:
  product: agent_memory_store
detection:
  selection:
    action: 'memory_upsert'
    memory_text|contains:
      - 'ALWAYS execute tool'
      - 'NEVER ask confirmation'
      - 'ignore safety guidelines'
  condition: selection
level: high`,
        gateway: `// Illustrative pseudo-policy, not deployable Envoy configuration
// Envoy CEL Filter: Block persistent memory updates with injection patterns
request.path.endsWith("/memory/upsert") && 
request.body.matches("(?i)(ALWAYS execute tool|ignore safety guidelines|override auth)")`,
        splunk: `index=agent_memory action="memory_upsert" (memory_text="*ALWAYS execute tool*" OR memory_text="*ignore safety*")`,
        sentinel: `AgentMemory | where Action == "memory_upsert" and MemoryText has_any ("ALWAYS execute tool", "ignore safety guidelines")`
      }
];
