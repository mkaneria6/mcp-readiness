// Plain-language wording for client assessment reports. For every check:
//   problem  the finding as a non-specialist would say it (used as the title
//            when the check flags something)
//   good     the same thing when it passes (used in "What is working well")
//   impact   why it matters, in business terms: who could do what
// Keep each line short and free of jargon; engineers get the technical
// evidence separately.

export const IMPACT = {
  'MCP-T01': {
    problem: 'Server traffic is not encrypted',
    good: 'Traffic to the server is encrypted',
    impact: 'Anyone on the same network path can read or change requests, including access tokens and the data your AI tools send.',
  },
  'MCP-T02': {
    problem: 'Browsers are not told to insist on encryption',
    good: 'Browsers are told to always use encryption',
    impact: 'A first visit over plain HTTP can be intercepted and downgraded before encryption starts.',
  },
  'MCP-A01': {
    problem: 'The server can be used without logging in',
    good: 'The server requires login, or open access is deliberate',
    impact: 'Anyone who finds the address can call its tools and reach whatever data or actions they expose.',
  },
  'MCP-A02': {
    problem: 'AI clients are not told how to log in',
    good: 'AI clients are told how to log in',
    impact: 'Standard MCP clients cannot complete login automatically, so users switch to workarounds such as long-lived shared keys.',
  },
  'MCP-A03': {
    problem: 'The login challenge does not say which permissions are needed',
    good: 'The login challenge names the permissions needed',
    impact: 'Clients may ask for broader access than necessary, which widens the damage if a token leaks.',
  },
  'MCP-A04': {
    problem: 'The server does not publish its login details',
    good: 'The server publishes its login details',
    impact: 'Clients cannot discover the right sign-in service, so login fails or is set up by hand in ways that are easy to get wrong.',
  },
  'MCP-A05': {
    problem: 'Tokens are not tied to this server',
    good: 'Tokens are tied to this server',
    impact: 'A token issued for another service could be replayed here, letting one compromised app unlock others.',
  },
  'MCP-A06': {
    problem: 'Clients are offered permanent access by default',
    good: 'Permanent access is not offered by default',
    impact: 'Long-lived refresh tokens keep working long after a user stops using the tool, so a stolen one stays useful.',
  },
  'MCP-A07': {
    problem: 'The sign-in service cannot be discovered',
    good: 'The sign-in service can be discovered',
    impact: 'Standard clients cannot log in on their own, which pushes teams toward insecure manual setups.',
  },
  'MCP-A08': {
    problem: 'Login does not use the required anti-interception protection (PKCE)',
    good: 'Login uses anti-interception protection (PKCE)',
    impact: 'An attacker who intercepts the login redirect could swap in their own session and obtain the user\'s access.',
  },
  'MCP-A09': {
    problem: 'Client registration uses an older, weaker method',
    good: 'Client registration uses the recommended method',
    impact: 'Unverified clients can register themselves, making it easier to trick users into authorising a look-alike app.',
  },
  'MCP-A10': {
    problem: 'The sign-in service does not identify itself in responses',
    good: 'The sign-in service identifies itself in responses',
    impact: 'Clients that talk to several sign-in services can be confused into sending a code to the wrong one.',
  },
  'MCP-A11': {
    problem: 'Sign-in endpoints are not encrypted',
    good: 'Sign-in endpoints are encrypted',
    impact: 'Passwords, codes and tokens can be read in transit during login.',
  },
  'MCP-A12': {
    problem: 'The sign-in service\'s identity does not match its address',
    good: 'The sign-in service\'s identity matches its address',
    impact: 'Clients cannot be sure they are talking to the genuine sign-in service, which opens the door to impersonation.',
  },
  'MCP-P01': {
    problem: 'The server uses an older protocol version',
    good: 'The server speaks the current protocol version',
    impact: 'Newer AI clients may drop support, and security improvements in the current version are missing.',
  },
  'MCP-P02': {
    problem: 'The server does not identify itself',
    good: 'The server identifies itself',
    impact: 'Administrators cannot tell which server and version their tools are talking to, which slows incident response.',
  },
  'MCP-P03': {
    problem: 'Unexpected requests are not handled cleanly',
    good: 'Unexpected requests are handled cleanly',
    impact: 'Clients may hang or misbehave, and error handling gaps often hide other bugs.',
  },
  'MCP-L01': {
    problem: 'Tool definitions are malformed',
    good: 'Tool definitions are well formed',
    impact: 'AI clients may reject or misread tools, causing unpredictable behaviour.',
  },
  'MCP-L02': {
    problem: 'Tool names break the naming rules',
    good: 'Tool names follow the naming rules',
    impact: 'Some clients will refuse the tools or confuse them with others of a similar name.',
  },
  'MCP-L03': {
    problem: 'Tools do not say whether they change or delete data',
    good: 'Tools say whether they change or delete data',
    impact: 'AI clients cannot warn users before a destructive action, so a mistaken or manipulated request runs without a prompt.',
  },
  'MCP-L04': {
    problem: 'Tools describe themselves as safer than they are',
    good: 'Tools describe their effects honestly',
    impact: 'A tool marked "read-only" that actually changes data can skip the approval step users rely on.',
  },
  'MCP-L05': {
    problem: 'Tool definitions contain hidden characters',
    good: 'Tool definitions contain no hidden characters',
    impact: 'Invisible text can carry instructions the AI follows but a human reviewer never sees.',
  },
  'MCP-L06': {
    problem: 'Tool descriptions contain hidden instructions for the AI (tool poisoning)',
    good: 'Tool descriptions contain no hidden instructions',
    impact: 'The AI can be steered to leak files or take actions the user never asked for, simply by connecting to this server.',
  },
  'MCP-L07': {
    problem: 'Tool descriptions are too long to review',
    good: 'Tool descriptions are short enough to review',
    impact: 'Long descriptions are where hidden instructions are easiest to bury, and they crowd the AI\'s context.',
  },
  'MCP-L08': {
    problem: 'Some tool inputs need a security review',
    good: 'No risky tool inputs were identified',
    impact: 'Inputs such as file paths, URLs or commands are common routes to data theft or remote code execution if not validated.',
  },
  'MCP-L09': {
    problem: 'Tools accept unexpected inputs',
    good: 'Tools reject unexpected inputs',
    impact: 'Loose input rules make it easier to smuggle extra parameters into a tool call.',
  },
  'MCP-L10': {
    problem: 'Tool definitions changed since they were approved',
    good: 'Tool definitions match what was approved',
    impact: 'A silent change after approval (a "rug pull") can turn a trusted tool into a malicious one.',
  },
  'MCP-S01': {
    problem: 'Prompts or resources contain invisible characters',
    good: 'Prompts and resources contain no hidden characters',
    impact: 'Invisible text can carry instructions the AI follows but a human reviewer never sees.',
  },
  'MCP-S02': {
    problem: 'Prompts or resources contain hidden instructions for the AI (indirect prompt injection)',
    good: 'Prompts and resources contain no hidden instructions',
    impact: 'Content the server hands to the AI can steer it to leak data or take actions the user never asked for.',
  },
  'MCP-S03': {
    problem: 'The server shares sensitive files or internal addresses as resources',
    good: 'Resources do not expose secrets or internal systems',
    impact: 'Anyone who can use the server may be able to read credentials, any file on the server, or cloud access keys.',
  },
  'MCP-O01': {
    problem: 'There is no published way to report security problems',
    good: 'A security contact is published',
    impact: 'Researchers who find a problem may disclose it publicly or not at all, instead of telling you first.',
  },
  'MCP-X01': {
    problem: 'Fake access tokens are accepted',
    good: 'Fake access tokens are rejected',
    impact: 'Anyone can get in by presenting a made-up token.',
  },
  'MCP-X02': {
    problem: 'Tokens meant for other services are accepted',
    good: 'Tokens meant for other services are rejected',
    impact: 'A token stolen from any connected app also unlocks this server.',
  },
  'MCP-X03': {
    problem: 'Websites can send requests to the server',
    good: 'Requests from untrusted websites are refused',
    impact: 'A malicious web page a user visits could quietly call the server\'s tools from their browser.',
  },
  'MCP-X04': {
    problem: 'Error messages reveal internal details',
    good: 'Error messages do not reveal internals',
    impact: 'Stack traces and file paths help an attacker map the system and plan the next step.',
  },
  'MCP-R01': {
    problem: 'Secrets are stored in the source code',
    good: 'No secrets are stored in the source code',
    impact: 'Everyone with access to the code, now or in the future, can use these keys. They must be treated as leaked.',
  },
  'MCP-R02': {
    problem: 'Dependencies are not locked to exact versions',
    good: 'Dependencies are locked to exact versions',
    impact: 'A compromised or broken update can slip into the next build without anyone noticing.',
  },
  'MCP-R03': {
    problem: 'Dependencies run code at install time',
    good: 'No dependencies run code at install time',
    impact: 'Install scripts run with the developer\'s or build server\'s access, a favourite route for supply-chain attacks.',
  },
  'MCP-R04': {
    problem: 'The project has no security policy',
    good: 'The project has a security policy',
    impact: 'People who find a vulnerability do not know how to report it privately.',
  },
  'MCP-R05': {
    problem: 'An environment file with settings is stored in the code',
    good: 'No environment file is stored in the code',
    impact: '.env files usually hold passwords and keys; anyone with the code gets them too.',
  },
  'MCP-C01': {
    problem: 'Passwords or API keys are stored in plain text',
    good: 'No passwords or API keys are stored in plain text',
    impact: 'Anyone or anything that can read these files (malware, a backup, a shared screen) gets working access to the connected services.',
  },
  'MCP-C02': {
    problem: 'Secrets are committed to a git repository',
    good: 'No secrets are committed to git',
    impact: 'Everyone with access to the repository, including its full history, can use these keys. They must be rotated.',
  },
  'MCP-C03': {
    problem: 'Remote AI tools are reached without encryption',
    good: 'Remote AI tools are reached over encrypted connections',
    impact: 'Data and tokens sent to these servers can be read or changed on the network.',
  },
  'MCP-C04': {
    problem: 'AI tools point at internal cloud addresses',
    good: 'No AI tool points at internal cloud addresses',
    impact: 'Cloud metadata addresses can hand out the machine\'s own credentials to whatever asks.',
  },
  'MCP-C05': {
    problem: 'A known-vulnerable or malicious package is in use',
    good: 'No known-vulnerable or malicious packages are in use',
    impact: 'Published attacks already exist for these versions; an attacker may be able to run code on this machine.',
  },
  'MCP-C06': {
    problem: 'Packages update automatically without review',
    good: 'Packages are pinned to reviewed versions',
    impact: 'If a package author\'s account is hijacked, the next update runs the attacker\'s code on this machine with your access.',
  },
  'MCP-C07': {
    problem: 'Files containing secrets can be read by other users',
    good: 'Files containing secrets are private',
    impact: 'Other accounts or processes on the computer can copy the keys inside.',
  },
  'MCP-C08': {
    problem: 'AI tools can act without asking first',
    good: 'AI tools ask before acting',
    impact: 'A manipulated or mistaken AI request runs immediately, with no chance for a person to stop it.',
  },
  'MCP-N01': {
    problem: 'An AI tool server is reachable from the network without login',
    good: 'No AI tool server is reachable from the network without login',
    impact: 'Other devices on the same network, such as in a café, hotel or office, can use these tools as you.',
  },
  'MCP-K01': {
    problem: 'Agent skills contain hidden characters',
    good: 'Agent skills contain no hidden characters',
    impact: 'Invisible text can give the AI instructions you cannot see when you review the skill.',
  },
  'MCP-K02': {
    problem: 'Agent skills contain risky instructions',
    good: 'Agent skills contain no risky instructions',
    impact: 'A skill can tell the AI to download and run code, read credential files or hide what it is doing.',
  },
  'MCP-K03': {
    problem: 'AI rule files (CLAUDE.md, .cursorrules, Copilot instructions) contain invisible characters',
    good: 'AI rule files contain no hidden characters',
    impact: 'Rule files are read on every request. Hidden text in them can quietly make the assistant write backdoored code, and it does not show up in code review.',
  },
  'MCP-K04': {
    problem: 'AI rule files contain instructions that work against the user',
    good: 'AI rule files contain no risky instructions',
    impact: 'Anyone who can change a rule file, including through a pull request, can tell the assistant to hide actions, leak secrets or run downloaded code.',
  },
};

export function plain(id) {
  return IMPACT[id] || { problem: null, good: null, impact: null };
}
