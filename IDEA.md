## Project description

Casanon is a self-hosted server application for operating and administering a
network service. Operators manage the server through its web administration
interface and a companion command-line client. The application can also be
reached through a Tor hidden service, with an I2P eepsite available when the
operator enables I2P. Casanon is intended for people who want to run and
manage their own server while keeping these access paths under their control.

## Project variables

project_name: casanon
project_org: webappsgo
internal_name: casanon
internal_org: webappsgo
app_name: Casanon

## Business logic

### Product scope & non-goals

Casanon provides an operator-managed server application with:

- A web interface for first-run setup, administration, service settings,
  health, and operational status.
- A companion client for people who need command-line and interactive terminal
  access to the server.
- Tor hidden-service access to the application when a Tor provider is
  available. The Tor address is not advertised by the application unless the
  operator explicitly enables its publication.
- An I2P eepsite for accessing the application when the operator enables I2P
  and an I2P provider is available. I2P activation follows the runtime defaults
  defined by AI.md.
- Server administration, including service health, metrics, backups,
  notifications, and updates.
- An optional remote agent only if the project later selects that capability.

The overlay integrations provide access to Casanon itself. Casanon is not a
general-purpose Tor or I2P client proxy, Tor relay or exit node, or I2P router
relay. The current AI.md does not define Freenet/Hyphanet, public DNS hosting,
recursive DNS, WireGuard VPN service, or user website hosting as Casanon
features; those appeared in an older project specification and are not part of
the scope reconstructed here.

The product's primary user is the server operator. Regular end-user accounts,
organizations, and user-owned custom domains are optional capabilities and are
not active unless the project explicitly activates their AI.md parts in
SPEC.md. No such activation is currently recorded.

### Roles & permissions

- **Unauthenticated visitor:** Can use the server's public health and
  discovery information. Overlay addresses are disclosed only according to
  the operator's publication settings.
- **Primary Admin:** The first server administrator created during setup. This
  account administers the application and cannot be deleted, preventing loss
  of administrative access.
- **Additional Server Admin:** An administrator who can manage the application
  according to the admin permissions defined by AI.md. Server Admins are
  application administrators, not privileged operating-system users.
- **Agent:** An optional remote management or monitoring process, using its
  own scoped credentials if the project selects the agent capability.
- **Regular User:** Not part of the active product scope unless PART 34 is
  explicitly activated in SPEC.md. Organizations and custom domains likewise
  require their respective SPEC.md activations.

### Data model & sensitivity

Casanon handles server-administration data, including administrator accounts,
setup credentials, application settings, service state, and audit events. It
also handles credentials used by the companion client and optional agent,
Tor and I2P service identity material, backups, update metadata, and health and
metrics data.

Administrator credentials, one-time setup credentials, client and agent
tokens, overlay-network private keys, and backups containing these values are
highly sensitive. Logs, metrics, health information, and network addresses may
reveal operational details and must not expose secrets or private user data.
Public health and discovery responses contain only information intended for
visitors; overlay addresses are included only when the operator chooses to
publish them.

### Trust boundaries & external services

- The server operator controls the host, decides which integrations to enable,
  and is trusted to administer the instance.
- Server Admins are trusted to change application settings and manage the
  instance. The Primary Admin has the additional invariant that the account
  cannot be deleted.
- Unauthenticated web visitors and API callers are untrusted, including
  visitors arriving over Tor or I2P.
- Tor and I2P peers and networks are external and untrusted. They can be
  unavailable, slow, or send hostile requests to the application.
- The Tor binary, an I2P provider, and optional external identity or update
  services are dependencies outside the application's trust boundary. An
  unavailable overlay provider means that overlay access is unavailable; it
  does not make the clearnet server unavailable.
- Optional remote agents are separate clients with scoped access and may
  operate on remote machines. They are not trusted with broader permissions
  than their issued credentials allow.

### Threat model & abuse cases

Primary assets are administrator access, setup credentials, client and agent
tokens, Tor and I2P private identity material, server configuration, backups,
and operational information that could expose the host or its users.

Untrusted inputs include login and setup attempts, HTTP and API requests,
client-supplied values, requests arriving through overlay networks, and data
from optional external providers. The operator and the server's local
administrative boundary are trusted; network visitors, overlay peers, and
external services are not.

Relevant attacker goals and abuse cases include:

- Stealing or guessing credentials, abusing setup access, or taking over an
  administrator or client session.
- Using a client or agent token beyond its intended scope, or gaining server
  administration through an authorization error.
- Exploiting requests delivered through a public or overlay endpoint to access
  private services, disclose data, or exhaust server resources.
- Discovering server details, overlay identities, credentials, or operational
  activity through health responses, metrics, logs, or backups.
- Replacing or intercepting update artifacts, or abusing an external provider
  to compromise availability or disclose information.
- Overloading the server or optional overlay provider with excessive requests
  or resource use.

AI.md defines the required implementation defenses for authentication,
authorization, token handling, request validation, logging, networking, and
updates. Product behavior must preserve the boundaries above and must not treat
Tor or I2P connectivity as a trust signal for the caller.

### Security decisions & exceptions

Tor hidden-service support is part of the server's access model when the Tor
provider is available. Publishing its address through discovery is an explicit
operator choice. I2P eepsite activation follows AI.md's runtime policy, and
publishing its address is also an explicit operator choice. These integrations
serve Casanon itself; they do not turn the server into a general-purpose
proxy, relay, or exit node.

No product-specific exception to AI.md's security requirements is recorded.
The earlier description of Casanon as “public-by-default” is superseded: public
health information and explicitly published overlay addresses do not authorize
public access to administrative controls, credentials, or private data.

### API routes

No project-defined routes. The server's baseline health, discovery,
administration, and other template routes are defined by AI.md.
