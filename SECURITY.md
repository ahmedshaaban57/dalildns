# Security

## Report a problem

Please don't open a public issue for a security problem. Use **Report a
vulnerability** on the repository's **Security** tab, which reaches only the
owner. Say what you did, what happened, and which version (`dnsrel version`).

Only the newest version gets fixes.

## What the program does on your computer

- The page listens on `127.0.0.1` only. It refuses requests that name another
  host, and starting a check needs a secret that is made fresh each time.
- The page loads nothing from the internet.
- It sends DNS questions only to the servers you pick, including one random
  name per round to see how missing names are handled.
- One of the servers picked by default is asked over encrypted DNS (HTTPS to
  1.1.1.1). Untick it if you do not want that.
- When servers give different addresses for a website, the page makes a secure
  connection to those addresses, public or inside your network (at most 6 per
  website), and looks only at the certificate. It requests no page and sends nothing else. If every address
  shows a certificate for another name, it asks them once more and compares them
  with the certificate of 1.1.1.1.
- It reads the hosts file of the computer, reports only lines about the websites you check, and never changes it.
- It changes no settings and needs no administrator rights.
- `dnsrel serve` and `dnsrel agent` are for networks: read the sections on
  tokens and TLS in [docs/REFERENCE.md](docs/REFERENCE.md) before opening them
  beyond one computer.
