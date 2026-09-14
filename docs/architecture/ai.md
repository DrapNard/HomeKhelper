# Optional AI Integrations

HomeKhelper does not require AI for any core function. Authentication,
authorization, files, storage, snapshots, applications, shares, generations,
and networking must all work fully with no AI model, API key, background model,
or external service.

An optional future AI plugin may provide assistance such as explaining health
events, drafting safe configuration changes for administrator review, searching
documentation, or summarizing logs after secrets are redacted. It must use the
same operation and authorization model as every other plugin.

The AI plugin must never receive unrestricted filesystem access, raw secrets,
ambient administrative authority, or permission to apply destructive actions
without a separately authorized user operation. Disabling it must remove its
runtime and network cost.
