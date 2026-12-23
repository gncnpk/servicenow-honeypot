![servicenow-honeypot banner](banner.svg)

# servicenow-honeypot

Low-interaction honeypot sensor for **CVE-2026-138442**, the unauthenticated
ServiceNow AI Platform sandbox escape, unsafe reflection, CWE-470.

CISA added CVE-2026-138442 to Known Exploited Vulnerabilities on
December 22, 2026, with a December 25, 2026 federal remediation deadline.
ServiceNow reported limited exploitation before remediation. No public
proof of concept and no published indicators were available when this
sensor was built on December 23, 2026.

This is not ServiceNow software. It contains no ServiceNow code, assets,
or trademarks beyond nominative references to the affected product and CVE.
Nothing a client sends is executed, reflected into code, loaded as a class,
or fetched. Replies are synthetic.

## Run

```sh
python3 servicenow_honeypot.py --host 0.0.0.0 --port 8082 --log servicenow-honeypot.log
```

Python 3 standard library only. JSON lines go to stdout and, with `--log`,
to the named file.

## What it watches

- ServiceNow-shaped paths: `login.do`, `navpage.do`, `xmlhttp.do`,
  `stats.do`, `sp`, `ess`, `/api/now/`, table list pages, OAuth token path
- AI Platform shaped paths and terms: AI, agent, Now Assist, virtual agent,
  LLM, GenAI, ML, predict
- Reflection and script markers: Java and Glide class names, class loading,
  `sysparm_processor`, `sysparm_scope`, Script Include, GlideRecord,
  `gs.`, eval and function payload shapes
- Loader and marker terms: curl, wget, certutil, PowerShell, shell,
  whoami, hostname, MachineName

`cve_2026_138442_likely` is true when reflection or script markers arrive
on a ServiceNow-shaped or AI-shaped request. That is a sensor heuristic,
not proof of exploitation. The exact CVE-2026-138442 request path was not
public at build time, so treat early counts as probe observations.

## Safety

- No code execution, no class loading, no outbound requests
- Request bodies capped at 256 KiB, previews capped at 4 KiB
- Authorization, cookie, token, password, and secret headers redacted in logs
- Run it isolated, with no credentials and no route to production systems

## Observations

See [SAMPLES.md](SAMPLES.md). Log submissions welcome by pull request:
one representative entry per source, redacted, malware URLs defanged,
no binaries, only logs you own or are authorized to share.

## License

MIT. See [LICENSE](LICENSE).
