function fail(reason) {
  process.stderr.write("Pi answer reserve failed: " + reason + "\n");
  process.exit(78);
}

export default function reserveAnswer(pi) {
  const flag = "anvil-answer-reserve";
  pi.registerFlag(flag, {type:"string", description:"Tokens reserved for the answer on each Anvil request"});
  pi.on("before_provider_request", (request, context) => {
    const {payload} = request, route = context.model;
    const requested = Number(pi.getFlag(flag));
    if (route?.id !== "llm.primary" || route.provider !== "anvil" ||
        payload?.model !== route.id || route.api !== "openai-completions")
      fail("unexpected route");
    const maximum = "max_tokens" in payload ? payload.max_tokens : payload.max_completion_tokens;
    if (("max_tokens" in payload) === ("max_completion_tokens" in payload) ||
        ![requested, maximum].every(Number.isSafeInteger) || requested < 1 || requested >= maximum)
      fail("need one output limit larger than the reserve");
    for (const conflict of ["chat_template_kwargs","max_output_tokens","extra_body","reasoning_budget","thinking","thinking_token_budget"])
      if (conflict in payload) fail("conflicting token controls");
    let cap = maximum - requested;
    if ("thinking_budget" in payload) {
      const prior = payload.thinking_budget;
      if (!Number.isSafeInteger(prior) || prior < 1) fail("invalid thinking budget");
      cap = Math.min(prior, cap);
    }
    process.stderr.write("anvil-review: thinking_budget=" + cap + " max_tokens=" + maximum + "\n");
    return {...payload, thinking_budget:cap};
  });
}
