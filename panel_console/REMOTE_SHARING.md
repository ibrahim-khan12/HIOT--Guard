# Live teammate dashboard on Vercel

The live lab remains on the presenter laptop. Vercel runs a small role-authenticated proxy; an authenticated loopback bridge supplies the existing five-module console. This is a live shared view, not a recording export or a cloud-hosted GNS3 lab.

## Current preparation

- Vercel project: `razor2/hiot-guard-live`; direct CLI deployment, no Git repository connected.
- Deploy only `panel_console/vercel/`. Do not deploy the repository root, captures, manifests, databases or `runs/`.
- Bridge: `127.0.0.1:8937`, forwarding only allowlisted read routes to the existing presentation on `127.0.0.1:8936` and digest-checked Module 5 packet evidence.
- Vercel requires Basic authentication with username `team`. The viewing password is distinct from the bridge token. Both values are randomly generated, independent of existing lab credentials.
- Authentication, write denial, route restrictions and proxy query preservation passed local checks. Two Python tests and three Node tests passed.
- First tunnel attempt returned HTTP 429; the approved retry succeeded. Production URL: https://hiot-guard-live.vercel.app/?run=live&page=testbed. Authenticated public checks returned HTTP 200 for the dashboard, Module 1 page, Module 2–4 status, Module 5 summary and live status. Unauthenticated public requests returned 401.
- The user explicitly approved making it online. Generated credentials and the tunnel origin are stored as sensitive production variables in Vercel. Local POST denial and proxy authorization tests passed. Browser interaction by a teammate remains to be checked.

## Local-only files

All credentials and executable/runtime files are under the Git-ignored `runs/remote-share/` directory. `credentials.json` contains the private bridge token and must never be sent to teammates. `TEAM-ACCESS.txt` contains only the viewer credentials and can be shared privately once the public deployment is verified. `.env.local` and `.vercel/` under the deployment folder are also ignored; do not publish their contents.

## Reproduce after approval

1. Keep the existing console owner (8935), presentation (8936), GNS3 VM and module services running. The live lab remains usable locally regardless of sharing status.
2. Verify the Cloudflare executable signature with `Get-AuthenticodeSignature runs/remote-share/cloudflared.exe`; require `Valid` and the Cloudflare signer.
3. On first start run `python -m panel_console.start_remote_share` from the repository root. It creates the bridge and tunnel without visible terminal windows. On restart inspect `runs/remote-share/processes.json` and existing process command lines before starting replacements; the helper refuses to overwrite an existing process record.
4. Obtain the assigned HTTPS `trycloudflare.com` origin from the tunnel log. A Quick Tunnel origin is temporary and may change on restart. Keep its process running for the entire demo.
5. Store `HIOT_BRIDGE_URL`, `HIOT_BRIDGE_TOKEN`, `HIOT_VIEWER_PASSWORD` and `HIOT_PRESENTER_PASSWORD` as sensitive production environment variables in `hiot-guard-live`. Values must be read from the local files, never placed in Git, printed in logs, or bundled into browser JavaScript.
6. Deploy from `panel_console/vercel` using `npx vercel --prod --yes`. This does not require a Git commit or push.
7. Verify unauthenticated requests receive 401, authenticated dashboard/modules load, viewer POST is denied and presenter POST validates bounded actions, original packet references survive, private tokens are absent, and live timestamps advance. Open all five modules in a browser. Report any backend unavailable state honestly; do not substitute saved traffic as live.
8. Give teammates the verified Vercel URL and viewer credentials privately. Run normal traffic and scenarios from the local console; teammates observe their results remotely.

## Limits and shutdown

Viewer access forwards only GET requests. Presenter access additionally forwards the existing bounded practice actions with same-origin validation; alert acknowledgement and resolution remain local. Large downloads above approximately 4 MiB return an explicit limit message; use local Wireshark for those captures. Quick Tunnels have no uptime guarantee. The dashboard will report an offline presenter when the laptop, gateway, tunnel or module services stop. After sharing, stop only the recorded sharing processes after checking their command lines; leave the local lab services intact. Rotate viewer credentials before reusing access with another audience.

Validation commands:

```powershell
python -m unittest panel_console.test_remote_gateway
node --test panel_console/vercel/test-proxy.mjs
```


## Presenter access
Presenter login is deployed. Its credentials are local-only in runs/remote-share/PRESENTER-ACCESS.txt. The presenter can submit only existing bounded practice actions through /api/action?run=live; same-origin validation, controller readiness, one outstanding scenario and UUID retry deduplication remain enforced. Viewer credentials cannot perform POST actions. On deployment verification the lab capture state was degraded, so scenario Run controls correctly remained disabled pending capture recovery. Nine Python and three Node regressions passed. No valid remote attack was dispatched during permission verification.
