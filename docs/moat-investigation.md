# Moat investigations

The dashboard requests a signed read credential for one alert and replay snapshot. The API checks the selected run, IDs, cutoff, and seven-day host-history window on each MCP call. The credential expires after two minutes. The generated MCP process receives the scoped credential. The app retains the dashboard and Claude credentials server-side.

LangChain gathers the selected alert, its flow, recent host history, and detector provenance over Synapse MCP. The workflow allows up to eight reads and 45 seconds. It searches a local Chroma index and sends sanitized flow summaries and selected reference excerpts to Claude for one structured assessment. The app checks the returned flow and reference IDs against the evidence it collected and shows tool activity. Partial evidence, invalid citations, and provider failure produce an inconclusive result. The API stores the validated summary and trace under the current browser session, replay, and alert.

## Reference catalogue

The [local catalogue](../data_prep/investigation_references.json) contains four defensive summaries of MITRE ATT&CK Enterprise v20.1 techniques and three project-authored runbooks. Chroma indexes TF-IDF vectors built from this fixed catalogue. The index rebuilds locally without an embedding service. Each reference carries an ID, a title, a source link, and a version. [Pinned ATT&CK snapshot](https://github.com/mitre-attack/attack-stix-data/blob/a8db2f52eb933c9c99060c123e088b3326d3a607/enterprise-attack/enterprise-attack-20.1.json) · [MITRE ATT&CK license and attribution](../data_prep/ATTACK-LICENSE.txt)

## Validate an anomalous flow

Review the alert timestamp and the direction, duration, packet counts, and byte counts of its referenced flow. Compare them with available host flows and expected activity. Describe directly visible measurements as observations. Keep technique matches as hypotheses and name the corroborating logs an analyst would need to validate them.

## Review host history and coverage

Anchor the seven-day window to the selected replay timestamp. Cite the returned flows and report the observed time span and page limit. The original dataset and the demo replay both provide sampled coverage. If a period has no matching records, describe it as a gap or an empty result for the selected archive and filters.

## Review a proposed response

Ask the analyst to corroborate the finding against authorized activity and affected services. Preserve the evidence links and rationale. Keep any recommendation within the simulated workspace so a later analyst decision can review the impact.
