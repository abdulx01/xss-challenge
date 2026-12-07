#XSS Ladder

### Solve it with these step.

1. You submit a URL to POST /report for the level you're on.
2. The headless browser visits it. If a JS dialog fires on the lab origin, that level is solved.
3. The server does current++ and the JSON response hands you three things: the flag, the level number, and the next URL (http://localhost:3005/l{current}).
4. Every higher level returns 403 "locked" until current reaches it — so you physically cannot touch L2 before solving L1.
