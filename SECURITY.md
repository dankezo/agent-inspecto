# Security Policy

## The short version

**A valid Inspecto token is full control of your browser.** The
`eval` command runs arbitrary JavaScript in any open tab, with that
tab's logged-in session. A token holder can read cookies and storage
and act as you on sites you are logged into. This is the product
working as designed - which is why the rules below matter.

- Only install Inspecto on your own machine and your own browser.
- One named token per agent. Scope tokens to the origins the agent
  needs; revoke by removing the token from the relay config.
- Never expose the relay to the internet without authentication in
  front of it. Beyond localhost, put it behind HTTPS and a reverse
  proxy you control, or a private network (VPN, Tailscale, SSH
  tunnel).
- Use the popup pause switch whenever agents should not act. While
  paused, every command returns `paused by owner`.
- Review the audit log if you ever wonder what an agent did. It
  records agent name, command type, origin, and a hash of the
  payload - never the payload itself.

## Reporting a vulnerability in Inspecto

If you find a security issue in Inspecto itself - for example a way
to bypass token auth, escape an origin scope, defeat the pause
switch, or leak data the audit log promises not to store - please
report it privately:

1. Use GitHub's private vulnerability reporting on this repository
   (Security tab, "Report a vulnerability"), if enabled.
2. Otherwise, open an issue that says only "security report, please
   contact me" with no technical details, and wait for a private
   channel.

Please do not publish exploit details in a public issue before a fix
is available. Reports about the intended capability itself ("a token
holder can run JavaScript in my tabs") are not vulnerabilities -
that is the documented design, gated by the token you issued.

## Supported versions

Only the latest release is supported. The relay and extension are
versioned together from 3.2.6 onward, except where the changelog
notes an extension-only release.
