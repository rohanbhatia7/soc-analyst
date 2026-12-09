# Host SOC Analyst on a cloud VM

The hosted setup serves the built frontend and FastAPI under the same HTTPS
hostname. PostgreSQL, uploaded files, and the Ollama model use Docker volumes.
The sign-in and signup pages are public. Reviewers create an app account to
upload logs and view their investigations.

1. Prepare a Linux VM with Docker and a current Compose plugin. Google Compute
   Engine is one option. A starting point for CPU inference is 4 vCPUs, 16 GiB of
   RAM, and at least 30 GiB of disk. Verify inference latency on the chosen VM.
   Allow inbound TCP 80 and 443 for browser traffic.
2. Point a hostname at the VM's static public IP. For a temporary preview,
   you can use an `sslip.io` hostname based on the IP, such as
   `203-0-113-10.sslip.io` for `203.0.113.10`. Copy the repository to the VM.
3. From the repository root, run
   `cp deploy/.env.hosted.example deploy/.env.hosted`. Enter the hostname and
   fresh credentials in `deploy/.env.hosted`. Use a URL-safe database password, such
   as a random hex string, and set the matching database URL. Its shape is
   `postgresql+psycopg://soc:PASSWORD@db:5432/soc_analyst`.
4. Start the hosted stack.

   ```sh
   ./deploy/start.sh
   ```

Open the HTTPS URL and create an app account.
Upload a bundled sample with local AI selected. Check that the timeline, findings,
evidence links, and AI summary all load before sharing the URL.

The hosted setup uses its own Compose project, environment file, and volumes.
Keep the preview to synthetic logs. The database, API and model service are
reachable only inside the Compose network. For a public certificate, the DNS
record and inbound HTTPS ports must be reachable by Caddy. See the
[Caddy HTTPS guide](https://caddyserver.com/docs/automatic-https).

To stop the hosted stack and retain its volumes, run:

```sh
docker compose --env-file deploy/.env.hosted --project-name soc-analyst-hosted \
  -f compose.yaml -f deploy/compose.hosted.yaml --profile ai down
```
