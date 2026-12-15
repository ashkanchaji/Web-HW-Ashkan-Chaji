# HTTP Monitor

Internet Engineering HW3 at Amirkabir University of Technology. This static HTTP monitoring dashboard uses HTML, CSS and browser JavaScript. All application data comes from the HTTP Monitor API described in `http-monitor.yaml`.

## Run locally

From the directory containing `index.html` and the YAML, open two terminals. Use Node.js 24.18 or newer for Prism. The first run of npx needs internet access to install the CLI.

```sh
npx @stoplight/prism-cli mock http-monitor.yaml
```

```sh
python3 -m http.server 8000 --bind localhost
```

Open <http://localhost:8000> in a modern browser. Prism accepts API requests at <http://localhost:4010>. The frontend has no install or build step.

To connect the HW4 Go backend, change `API_BASE_URL` on line 1 of `script.js` from `http://localhost:4010` to `http://localhost:8080`. Reload the page. A backend served from a different origin must allow the frontend's origin, methods, Authorization and Content-Type headers through CORS.

## Evaluation walkthrough

1. Choose **Register**. Try `Ledger_2` and `test-password` as valid-format inputs. Prism returns an example username. Prism returns the contract’s sample token for valid-format credentials, even without registering first. The real backend verifies credentials and returns HTTP 401 when they are invalid.
2. Choose **View** beside a website. The table shows the last server-reported status, interval, threshold, UTC check time, HTTP code and consecutive failures. The status strip counts rows in the most recent successful list.
3. Choose a UTC date and load statistics. Compare the returned total and success/failure counts with the proportional bar. Alert history preserves the server's alert order and each alert's original threshold. Prism's static report example is dated 2026-12-05, even when another date is requested. The report labels the actual returned date.
4. Add an HTTP(S) URL with an interval of 30–300 seconds and an integer threshold of 0–100. Use **Edit settings** in the selected website’s details to change either setting. Each successful write displays the actual returned endpoint in a separate receipt. **Refresh** fetches the authoritative list. Prism can report success for registration, creation and editing while subsequent reads still return its fixed examples.
5. Reload to restore the current tab's session. Sign out to clear it. To check a connection failure, stop Prism and refresh the register.

## JavaScript and session lifecycle

Forms validate input before calling the shared request helper. It uses fetch, JSON for writes, and the login response's opaque access token as a bearer credential on protected requests. The submitted username and access token are saved in sessionStorage. Passwords are never saved by the application. The API decides whether a session is still valid. A protected HTTP 401 clears the session, cancels requests and returns to sign-in.

The register is kept in memory and keyed by endpoint ID, so duplicate URL strings remain distinct. Inspection requests for alerts and statistics run independently. Changing endpoints cancels both previous reads, and changing the date invalidates the previous report. The API owns monitoring and alert generation.

------------------------------------------------------------------------------------------------------------------------------------------

#### AI assistance
```
AI was used to get help for writting the README file and the instructions. also used for debugging and making changes in html, css and javascript files
```