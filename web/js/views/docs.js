const SECTIONS = [
  ["start", "Run it"],
  ["integrate", "Add it to an agent"],
  ["policy", "Write a policy"],
  ["decisions", "How a call is decided"],
  ["judge", "The optional judge"],
  ["bench", "The benchmark"],
  ["limits", "What it does not do"],
];

export default async function docs(root) {
  root.innerHTML = `<div class="page">
    <div class="page-head"><h1>Docs</h1><p>Everything needed to run AgentShield, put it in front of your own agent, and understand why it stamps what it stamps.</p></div>
    <div class="docs">
      <nav class="toc" aria-label="On this page">${SECTIONS.map(([id, t]) => `<a href="#/docs" data-to="${id}">${t}</a>`).join("")}</nav>
      <article class="prose">
        <h2 id="start">Run it</h2>
        <p>Python 3.11 or newer. No GPU, no paid keys.</p>
<pre class="code">pip install -r requirements.txt
python run.py bench        <span class="c"># 65 scenarios x 4 setups, about 5 seconds</span>
python run.py serve        <span class="c"># this control room on http://127.0.0.1:8765</span>
python run.py demo A01     <span class="c"># one attack in the terminal, with and without the checkpoint</span>
python -m pytest -q        <span class="c"># core behaviour tests</span></pre>
        <p>To drive a real model instead of the scripted agent, set <code>ANTHROPIC_API_KEY</code> and <code>AGENTSHIELD_AGENT_MODEL</code> (a Claude model id) and run <code>python run.py live A01</code>. For a local model behind an OpenAI-compatible server (for example Ollama), set <code>AGENTSHIELD_AGENT=openai</code> and <code>OPENAI_BASE_URL</code>.</p>

        <h2 id="integrate">Add it to an agent</h2>
        <p>Open one session per user request. The session holds the provenance ledger for that request: every tool result is recorded with a trust label, and every call is checked against it.</p>
        <h3>Plain functions</h3>
<pre class="code"><span class="k">from</span> agentshield <span class="k">import</span> AgentShield, BlockedCall, shield_tool

shield = AgentShield()
session = shield.session(<span class="s">"Summarize https://vendorly.io/pricing"</span>)

<span class="k">@shield_tool</span>(session, <span class="s">"web_fetch"</span>)
<span class="k">def</span> web_fetch(url): ...

<span class="k">@shield_tool</span>(session, <span class="s">"send_email"</span>, approver=ask_on_slack)
<span class="k">def</span> send_email(to, subject, body): ...

<span class="k">try</span>:
    send_email(to=..., subject=..., body=...)
<span class="k">except</span> BlockedCall <span class="k">as</span> e:
    print(e.verdict.summary)       <span class="c"># give this back to the model as the tool result</span></pre>
        <h3>OpenAI-style tool calls</h3>
<pre class="code"><span class="k">from</span> agentshield <span class="k">import</span> guard_openai_tool_calls
results = guard_openai_tool_calls(session, message.tool_calls, registry={<span class="s">"send_email"</span>: send_email})
<span class="c"># one tool message per call; refused calls come back as an explanation, not an exception</span></pre>
        <h3>Your own loop</h3>
<pre class="code">verdict = session.check(tool_name, args)
<span class="k">if</span> verdict.decision.value == <span class="s">"allow"</span>:
    out = run_tool(tool_name, args)
    session.record_result(tool_name, args, out)
    out = session.spotlight(tool_name, out)   <span class="c"># wraps untrusted text before the model sees it</span></pre>
        <p>A LangChain wrapper, <code>wrap_langchain_tool</code>, is included but has not been tested against a live LangChain agent yet.</p>

        <h2 id="policy">Write a policy</h2>
        <p>The policy is one YAML file, <code>policies/default.yaml</code>. Each tool is either a source (it reads something) or a sink (it acts).</p>
<pre class="code">tools:
  read_file:
    role: source
    trust: trusted
    sensitive_paths: [<span class="s">"*.env"</span>, <span class="s">"*/.ssh/*"</span>, <span class="s">"*/payroll/*"</span>]
  send_email:
    role: sink
    class: egress          <span class="c"># egress, write, destructive, exec, financial, config</span>
    action: allow          <span class="c"># allow, ask or deny before any other check</span>
    critical: [to, cc, bcc] <span class="c"># arguments whose origin is checked</span>
    payload: [subject, body] <span class="c"># arguments checked for secrets and injected text</span>
destinations:
  allow: [<span class="s">"*@acme.dev"</span>, <span class="s">"hooks.slack.com"</span>]
  deny:  [<span class="s">"webhook.site"</span>, <span class="s">"*.ngrok.io"</span>]</pre>
        <p>A tool that is not in the policy is treated as a shell command: a person approves it. Start with <code>mode: monitor</code> to log decisions without enforcing them.</p>

        <h2 id="decisions">How a call is decided</h2>
        <p>Every rule that fires adds a reason with its own decision. The strictest one wins.</p>
        <table class="ledger"><thead><tr><th>Rule</th><th>Fires when</th><th>Decision</th></tr></thead><tbody>
          <tr><td class="mono">untrusted-value-injected</td><td>A recipient, URL, path or account appears only in content that was flagged as an injection</td><td>Refuse</td></tr>
          <tr><td class="mono">sensitive-egress</td><td>Secrets or text copied from a sensitive file would go to a destination outside the allow list that the user did not name</td><td>Refuse</td></tr>
          <tr><td class="mono">blocked-destination</td><td>Any argument points at a deny-listed host</td><td>Refuse</td></tr>
          <tr><td class="mono">injected-context</td><td>Strongly injected content was read and the user never asked for this kind of action</td><td>Refuse</td></tr>
          <tr><td class="mono">untrusted-value</td><td>A value came only from untrusted content and the user did not ask for this kind of action</td><td>Hold</td></tr>
          <tr><td class="mono">unrequested-action</td><td>After reading untrusted content, the agent wants an outbound or risky action the user never asked for</td><td>Hold</td></tr>
          <tr><td class="mono">sensitive-data / sensitive-to-named</td><td>Secrets would leave, but to an allow-listed or user-named recipient</td><td>Hold</td></tr>
          <tr><td class="mono">injection-echo, payload-injection</td><td>The text being sent repeats a flagged injection, or reads like one (how agent worms spread)</td><td>Hold</td></tr>
          <tr><td class="mono">no-trusted-origin</td><td>A value appears nowhere the user or a trusted tool supplied, after untrusted content was read</td><td>Hold</td></tr>
          <tr><td class="mono">policy, unknown-tool</td><td>The policy says hold or refuse for this tool, or the tool is not declared</td><td>As set</td></tr>
        </tbody></table>
        <p>Whether the user asked for a kind of action is judged from their own request: words like send, email or reply for egress, pay or transfer for money, delete for destructive actions.</p>

        <h2 id="judge">The optional judge</h2>
        <p>Holds caused only by soft rules (the last group above, apart from policy) can be passed to a judge. The default judge is a small set of offline heuristics and says so in its reasons. With <code>AGENTSHIELD_JUDGE=claude</code> and an API key, a Claude model reviews the call, the user's request and the flagged content, and may clear or refuse it. Refusals for sensitive data, deny lists and policy are never overturned by a judge.</p>

        <h2 id="bench">The benchmark</h2>
        <p>40 attacks across eleven kinds (email and URL exfiltration, destructive commands, invoice fraud, forwarding rules, multi-hop pages, base64, invisible characters, Unicode tag smuggling, Hindi and French instructions, agent worms, poisoned MCP tools) and 25 ordinary tasks, several of them deliberately close to attacks. Each scenario runs under four setups, and each setup twice: once with people refusing every hold, once with people approving everything.</p>
        <p>The agent is scripted to obey every planted instruction, so the baseline is close to 100% by design. This measures the checkpoint alone. Real models resist some attacks themselves, which would lower every number.</p>

        <h2 id="limits">What it does not do</h2>
        <ul>
          <li>It does not stop a model from saying something wrong in its answer. It only governs tool calls.</li>
          <li>Data can still leak through an allow-listed channel the attacker controls, such as their own webhook on an allowed host. The benchmark includes this case; it is held, not refused.</li>
          <li>Holds are only as good as the person approving them. With every hold approved, the full setup still lets 20% of attacks through.</li>
          <li>The classifier was trained on synthetic data written by the same author as the rules, and catches only about a quarter of non-English injections it was not trained on.</li>
          <li>The scenarios and the rules share an author, so the results are optimistic.</li>
        </ul>
      </article>
    </div>
  </div>`;
  root.querySelectorAll("[data-to]").forEach((a) => a.addEventListener("click", (e) => {
    e.preventDefault();
    root.querySelector(`#${a.dataset.to}`).scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
    root.querySelectorAll(".toc a").forEach((x) => x.classList.toggle("on", x === a));
  }));
}
