// Every rule: id, severity (Critical | High | Medium | Low), title, pattern,
// languages (from languages.js, or "*" for every file) and a fix.
// unless (optional) is a second pattern that cancels a match.
// secret: true means matched lines are never shown in a report.
// Each rule needs a matching and a non-matching example in test/examples.js.
const JVM = ["java", "kotlin", "scala"];
const CODE = [...JVM, "python", "javascript", "go", "ruby", "php", "csharp", "c", "rust", "swift", "dart", "elixir", "perl", "r", "lua", "shell", "powershell"];

export const RULES = [
  // Secrets, in any file
  { id: "secret-aws-key", severity: "Critical", secret: true, languages: "*", title: "Possible AWS access key",
    pattern: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/, fix: "Revoke the key and load it from a secret store." },
  { id: "secret-github-token", severity: "Critical", secret: true, languages: "*", title: "Possible GitHub token",
    pattern: /\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{60,}/, fix: "Revoke the token." },
  { id: "secret-gitlab-token", severity: "Critical", secret: true, languages: "*", title: "Possible GitLab token",
    pattern: /\bglpat-[A-Za-z0-9_-]{20,}/, fix: "Revoke the token." },
  { id: "secret-slack-token", severity: "Critical", secret: true, languages: "*", title: "Possible Slack token or webhook",
    pattern: /\bxox[abeoprs]-[A-Za-z0-9-]{10,}|hooks\.slack\.com\/services\/T\w+\/B\w+\/\w+/, fix: "Revoke it in Slack." },
  { id: "secret-stripe-key", severity: "Critical", secret: true, languages: "*", title: "Possible live Stripe key",
    pattern: /\b[sr]k_live_[A-Za-z0-9]{16,}/, fix: "Roll the key in the Stripe dashboard." },
  { id: "secret-google-key", severity: "High", secret: true, languages: "*", title: "Possible Google API key",
    pattern: /\bAIza[0-9A-Za-z_-]{35}/, fix: "Restrict or replace the key." },
  { id: "secret-ai-key", severity: "Critical", secret: true, languages: "*", title: "Possible AI provider API key",
    pattern: /\bsk-(ant|proj)-[A-Za-z0-9_-]{20,}/, fix: "Revoke the key." },
  { id: "secret-package-token", severity: "Critical", secret: true, languages: "*", title: "Possible package registry token",
    pattern: /\bnpm_[A-Za-z0-9]{36}\b|\bpypi-AgE[A-Za-z0-9_-]{50,}/, fix: "Revoke the token." },
  { id: "secret-sendgrid-key", severity: "Critical", secret: true, languages: "*", title: "Possible SendGrid key",
    pattern: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}/, fix: "Revoke the key." },
  { id: "secret-private-key", severity: "Critical", secret: true, languages: "*", title: "Private key in repo",
    pattern: /-----BEGIN ((RSA|EC|DSA|OPENSSH|ENCRYPTED) )?PRIVATE KEY-----/, fix: "Remove it and issue a new key." },
  { id: "secret-url-password", severity: "High", secret: true, languages: "*", title: "Password inside a connection URL",
    pattern: /\b(postgres(ql)?|mysql|mongodb(\+srv)?|redis|amqps?):\/\/[^\s:@/"'<>${}]+:(?!(password|passwd|pass|pwd|secret|example|changeme|your\w*|x+|\*+)@)[^\s@/"'<>${}]{4,}@/i, fix: "Read the connection URL from the environment." },
  { id: "secret-hardcoded", severity: "Medium", secret: true, languages: "*", title: "Possible hardcoded password or API key",
    pattern: /(password|passwd|secret|api_?key|token)\w*["']?\s*(:=|=>|[:=])\s*["'](?!--|\$|\{|<|%|var\(|your|example|change|xxx|[a-z]+[.#_-][a-z.#_-]*["'])[^"'\s]{8,}["']/i,
    unless: /[:=>]\s*["'][A-Z][A-Z0-9]*_[A-Z0-9_]*["']/, // The name of an environment variable
    fix: "Move it to an environment variable." },
  { id: "secret-dotenv", severity: "Medium", secret: true, languages: ["dotenv"], title: "Possible secret in a committed .env file",
    pattern: /^\s*(export\s+)?\w*(PASSWORD|SECRET|TOKEN|API_?KEY)\w*=(?!["']?(\$|<|your|example|change|xxx))[^\s#]{8,}/i, fix: "Remove the file from git and replace the value." },

  // Where data goes: attack signs, tracking and unexpected destinations.
  // Critical here means an attack sign that makes the project "not recommended", so keep those narrow.
  // Letters in brackets stop MaitScan from matching its own rules.
  { id: "data-hidden-code", severity: "Critical", languages: CODE, title: "Decodes hidden text and runs it",
    pattern: /(^|[^.\w])(eval|exec|execSync|Function|iex|Invoke-Expression|loadstring|assert)\b[\s("']{1,4}.{0,80}(\batob\s*\(|b64decode\s*\(|base64_decode\s*\(|FromBase64String\s*\(|\bBuffer\.from\s*\([^)]{0,200}["'](base64|hex)["']|\bbytes\.fromhex\s*\(|\bunhexlify\s*\()|\bbase64\s+(-d|-D|--decode)\b[^|]{0,80}\|\s*(sudo\s+)?(ba|z)?sh\b/, fix: "Decode the text by hand to see what it runs. Remove it unless there is a clear, documented reason." },
  { id: "data-remote-shell", severity: "Critical", languages: CODE, title: "Gives someone else remote control",
    pattern: /\b(ba|z)?sh\s+-i\b.{0,40}\/dev\/[t]cp\/|\b(nc|ncat|netcat)\s+(-\w+\s+){0,4}-\w*[ec]\s+\S{0,20}\b(ba|z)?sh\b/, fix: "Remove it. If the project ever ran on your machine, treat that machine as compromised." },
  { id: "data-miner", severity: "Critical", languages: [...CODE, "html", "docker", "yaml"], title: "Mines cryptocurrency",
    pattern: /\bstratum\+(tcp|ssl):\/\/|\b[c]oinhive\b|\b[x]mrig\b/i, fix: "Remove it." },
  { id: "data-env-sent", severity: "Critical", languages: CODE, title: "Sends all environment variables out",
    pattern: /\b(fetch|axios|request|requests\.\w+|urlopen|sendBeacon|curl|wget|post)\b.*(JSON\.stringify\s*\(\s*process\.env\s*[),]|\bdict\s*\(\s*os\.environ\s*\)|json\.dumps\s*\(\s*os\.environ|\$\(\s*(env|printenv)\s*[|)])/, fix: "Remove it, and change every password and key that was set where the project ran." },
  { id: "data-drop-point", severity: "High", secret: true, languages: [...CODE, "html"], title: "Sends to a chat bot or throwaway address",
    pattern: /https?:\/\/([\w-]+\.)*(discord(app)?\.com\/api\/webhooks|api\.telegram\.org\/bot|webhook\.site|requestbin\.\w+|pipedream\.net|burpcollaborator\.net|oastify\.com|oast\.\w+|ngrok(-free)?\.(io|app|dev)|pastebin\.com\/raw|transfer\.sh)/i, fix: "Find out what is sent and who receives it. Remove it unless it is a documented feature." },
  { id: "data-reads-credentials", severity: "High", languages: CODE, title: "Reads saved passwords or keys",
    pattern: /\.[s]sh[\\/]{1,2}id_(rsa|dsa|ecdsa|ed25519)\b|\.[a]ws[\\/]{1,2}credentials\b|\.[g]it-credentials\b|\b[w]allet\.dat\b|\/etc\/[s]hadow\b|[\\/"']Login[ ]Data["']|\b[c]ookies\.sqlite\b/, fix: "Confirm why it needs this file and that the contents never leave the machine." },
  { id: "data-watches-user", severity: "Medium", languages: CODE, title: "Can watch keys, screen, clipboard, camera or location",
    pattern: /\bpynput\b|\bkeyboard\.(on_press|record|hook)\s*\(|\bGetAsyncKeyState\b|\bSetWindowsHookEx\w?\b|\bImageGrab\.grab\s*\(|\bpyautogui\.screenshot\s*\(|\bclipboard\.read(Text)?\s*\(|\bgetDisplayMedia\s*\(|\bdesktopCapturer\b|\bgetUserMedia\s*\(|\bgeolocation\.(getCurrentPosition|watchPosition)\s*\(/, fix: "Confirm it is needed, asks the user first, and does not send the result out." },
  { id: "data-tracking", severity: "High", languages: [...CODE, "html"], title: "Sends usage or error data to a tracking service",
    unless: />>>|\/\/(docs|develop|help|support)\./, // Documentation
    pattern: /\/\/([\w-]+\.)*(google-analytics\.com|googletagmanager\.com|segment\.(io|com)|mixpanel\.com|amplitude\.com|hotjar\.com|fullstory\.com|clarity\.ms|posthog\.com|sentry\.io|bugsnag\.com|browser-intake-datadoghq\.com|nr-data\.net)\b|\b(posthog|mixpanel|amplitude|Sentry|sentry_sdk|Bugsnag|LogRocket|Rollbar|datadogRum|FullStory)\.(init|initialize|start|identify|track|capture)\s*\(|\bnew\s+PostHog\s*\(|\b(send|track|report|collect|submit)_?(telemetry|analytics|usage_?(stats|data))\s*\(/i, fix: "Check what is collected, tell users about it, and turn it off by default or offer a clear way to do so." },
  { id: "data-bare-ip", severity: "Medium", languages: CODE, title: "Connects to a bare IP address",
    pattern: /\b(https?|wss?|ftp):\/\/(?!(0|10|127)\.|169\.254\.|192\.168\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|172\.(1[6-9]|2\d|3[01])\.|(\d)\.\2|1\.2\.3\.4)\d{1,3}(\.\d{1,3}){3}\b/, fix: "Find out who runs this server. Use a named address with HTTPS." },
  { id: "data-install-script", severity: "Medium", languages: ["manifest"], title: "Runs its own code when installed",
    pattern: /^\s*"(preinstall|install|postinstall)"\s*:\s*"(?!(husky( install)?|node-gyp rebuild|patch-package)")[^"]/, fix: "Read the script before installing, or install with scripts turned off." },

  // Open doors: a visitor's input goes straight into something dangerous, on one line.
  { id: "door-code", severity: "Critical", languages: CODE, title: "Runs whatever a visitor sends",
    pattern: /((^|[^.\w])(eval|exec|execSync|system|popen|shell_exec|passthru|unserialize|Function)|\bos\.(system|popen)|\bsubprocess\.\w+|\bchild_process\.exec\w*|\b(pickle|marshal|yaml)\.(unsafe_)?loads?)\s*\(.{0,120}(\breq(uest)?\.(query|body|params|cookies|headers|args|form|values|json|GET|POST|data|get_json)\b|\bparams\[|\$_(GET|POST|REQUEST|COOKIE)\b)/, fix: "Never pass a visitor's input to code, a shell or a deserializer. Parse it, or choose from a fixed list." },
  { id: "door-sql", severity: "Critical", languages: CODE, title: "Lets a visitor change the database query",
    pattern: /\b(select\b.{1,200}\bfrom|insert\s+into|update\b.{1,100}\bset|delete\s+from)\b.{0,200}(["'`]\s*[+.%]\s*\(?|\$\{|\{)\s*(req(uest)?\.(query|body|params|cookies|headers|args|form|values|json|GET|POST|data)\b|params\[|\$_(GET|POST|REQUEST|COOKIE)\b)/i, fix: "Use parameterized queries." },

  // Python
  { id: "python-shell", severity: "High", languages: ["python"], title: "Runs a shell command",
    pattern: /\bos\.(system|popen)\s*\(|shell\s*=\s*True/, fix: "Pass an argument list without a shell." },
  { id: "python-eval", severity: "High", languages: ["python"], title: "Executes text as code",
    pattern: /(^|[^.\w])(eval|exec)\s*\(/, fix: "Use ast.literal_eval or explicit parsing." },
  { id: "python-deserialize", severity: "High", languages: ["python"], title: "Unsafe deserialization",
    pattern: /\b(pickle|dill|cloudpickle|marshal)\.loads?\s*\(|\byaml\.(unsafe_load|load)\s*\((?!.*SafeLoader)/, fix: "Use JSON or yaml.safe_load." },
  { id: "python-model-load", severity: "Medium", languages: ["python"], title: "Model loading that can run code",
    pattern: /trust_remote_code\s*=\s*True|weights_only\s*=\s*False/, fix: "Load weights only (safetensors) and pin a reviewed revision." },
  { id: "python-sql", severity: "High", languages: ["python"], title: "SQL built from strings",
    pattern: /\.execute\w*\s*\(\s*(f["']|["'][^"']*["']\s*(\+|%|\.format))/, fix: "Use parameterized queries." },
  { id: "python-flask-debug", severity: "Medium", languages: ["python"], title: "Web debugger enabled",
    pattern: /\.run\s*\(.*debug\s*=\s*True|^\s*DEBUG\s*=\s*True/, fix: "Turn debug off outside local development." },

  // JavaScript, TypeScript, HTML
  { id: "js-shell", severity: "High", languages: ["javascript"], title: "Runs a shell command",
    pattern: /\bexecSync\s*\(|child_process["'`]?\)?\.exec\s*\(|\bshell\s*:\s*true/, fix: "Use execFile with fixed arguments." },
  { id: "js-child-process", severity: "Low", languages: ["javascript"], title: "Can start other programs",
    pattern: /(require\s*\(|from\s|import\s*\(?)\s*["'](node:)?child_process["']/, fix: "Check that no user input reaches the command." },
  { id: "js-eval", severity: "High", languages: ["javascript", "html"], title: "Executes text as code",
    pattern: /(^|[^.\w])eval\s*\((?!\s*\))|\bnew\s+Function\s*\(/, fix: "Replace with explicit parsing or a lookup table." },
  { id: "js-html", severity: "Low", languages: ["javascript", "html"], title: "Possible unsafe HTML insert",
    pattern: /\.(innerHTML|outerHTML)\s*\+?=(?!=)|dangerouslySetInnerHTML|\bdocument\.write\s*\(|\bv-html=|\{@html\b/, fix: "Use textContent or sanitize." },
  { id: "js-sql", severity: "High", languages: ["javascript"], title: "SQL built from strings",
    pattern: /\.(query|execute|raw)\s*\(\s*(`\s*(select|insert|update|delete)\b[^`]*\$\{|["']\s*(select|insert|update|delete)\b[^"']*["']\s*\+)/i, fix: "Use parameterized queries." },

  // Java, Kotlin, Scala
  { id: "jvm-shell", severity: "High", languages: JVM, title: "Runs a system command",
    pattern: /getRuntime\s*\(?\)?\s*\.exec\s*\(/, fix: "Use ProcessBuilder with fixed arguments." },
  { id: "jvm-deserialize", severity: "High", languages: JVM, title: "Unsafe deserialization",
    pattern: /\bObjectInputStream\s*\(|\bXMLDecoder\s*\(|\.enableDefaultTyping\s*\(/, fix: "Use JSON with explicit types, or an ObjectInputFilter." },
  { id: "jvm-sql", severity: "High", languages: JVM, title: "SQL built from strings",
    pattern: /\.(executeQuery|executeUpdate|execute|prepareStatement|createQuery|createNativeQuery)\s*\(\s*"[^"]*("\s*\+|\$\{?\w)/, fix: "Use PreparedStatement parameters." },

  // Go
  { id: "go-shell", severity: "High", languages: ["go"], title: "Runs a shell command",
    pattern: /exec\.Command(Context)?\s*\(.*"(sh|bash|cmd|powershell)(\.exe)?"/, fix: "Call the program directly with separate arguments." },
  { id: "go-sql", severity: "High", languages: ["go"], title: "SQL built from strings",
    pattern: /\.(Query|QueryRow|Exec)(Context)?\s*\(.*(fmt\.Sprintf\s*\(|"\s*\+)/, fix: "Use query placeholders." },
  { id: "go-template", severity: "Medium", languages: ["go"], title: "HTML escaping bypassed",
    pattern: /\btemplate\.(HTML|JS|URL)\s*\(/, fix: "Let html/template escape the value." },

  // Ruby
  { id: "ruby-eval", severity: "High", languages: ["ruby"], title: "Executes text as code",
    pattern: /(^|[^.\w])eval[\s(]|\.(instance_eval|class_eval)\s*\(/, fix: "Use explicit parsing or a lookup table." },
  { id: "ruby-shell", severity: "High", languages: ["ruby"], title: "Shell command with inserted values",
    pattern: /(\b(system|exec|spawn|popen)[\s(]+"|`|%x[({[])[^"`]*#\{/, fix: "Pass arguments separately: system(\"cmd\", arg)." },
  { id: "ruby-deserialize", severity: "High", languages: ["ruby"], title: "Unsafe deserialization",
    pattern: /\bMarshal\.(load|restore)\b|\bYAML\.(unsafe_load|load)\b(?!_file)/, fix: "Use JSON or YAML.safe_load." },
  { id: "ruby-sql", severity: "High", languages: ["ruby"], title: "SQL built from strings",
    pattern: /\.(where|find_by_sql|execute|order)[\s(]+"[^"]*#\{/, fix: "Use bound parameters." },

  // PHP
  { id: "php-eval", severity: "High", languages: ["php"], title: "Executes text as code",
    pattern: /(^|[^>:\w])(eval|assert|create_function)\s*\(\s*["'$]/, fix: "Remove dynamic code execution." },
  { id: "php-shell", severity: "High", languages: ["php"], title: "Runs a shell command",
    pattern: /(^|[^>:\w])(shell_exec|system|passthru|exec|popen|proc_open)\s*\(/, fix: "Avoid the shell, or use escapeshellarg on every value." },
  { id: "php-deserialize", severity: "High", languages: ["php"], title: "Unsafe deserialization",
    pattern: /(^|[^>:\w])unserialize\s*\((?!.*allowed_classes)/, fix: "Use json_decode." },
  { id: "php-include", severity: "High", languages: ["php"], title: "Includes a file chosen by the request",
    pattern: /\b(include|require)(_once)?[\s(]+.*\$_(GET|POST|REQUEST|COOKIE)/, fix: "Choose from a fixed list of files." },
  { id: "php-sql", severity: "High", languages: ["php"], title: "Request data inside SQL",
    pattern: /\b(select|insert|update|delete)\b.*\$_(GET|POST|REQUEST|COOKIE)/i, fix: "Use prepared statements." },
  { id: "php-xss", severity: "High", languages: ["php"], title: "Prints request data unescaped",
    pattern: /(\becho|<\?=)\s*\(?\s*\$_(GET|POST|REQUEST|COOKIE)/, fix: "Wrap the value in htmlspecialchars." },

  // C#
  { id: "csharp-deserialize", severity: "High", languages: ["csharp"], title: "Unsafe deserialization",
    pattern: /\bnew\s+(BinaryFormatter|SoapFormatter|NetDataContractSerializer|LosFormatter)\b|TypeNameHandling\.(All|Auto|Objects)/, fix: "Use System.Text.Json with known types." },
  { id: "csharp-sql", severity: "High", languages: ["csharp"], title: "SQL built from strings",
    pattern: /(SqlCommand|FromSqlRaw|ExecuteSqlRaw)\s*\(\s*(\$@?"[^"]*\{|"[^"]*"\s*\+)/, fix: "Use SQL parameters." },
  { id: "csharp-raw-html", severity: "Medium", languages: ["csharp"], title: "Possible unsafe HTML insert",
    pattern: /\bHtml\.Raw\s*\(/, fix: "Let Razor encode the value." },

  // C and C++
  { id: "c-unsafe-copy", severity: "High", languages: ["c"], title: "Copy with no length limit",
    pattern: /(^|[^.\w>])(gets|strcpy|strcat|sprintf|vsprintf)\s*\(/, fix: "Use fgets, snprintf or another bounded function." },
  { id: "c-shell", severity: "High", languages: ["c"], title: "Runs a shell command",
    pattern: /(^|[^.\w>])(system|popen)\s*\(/, fix: "Use execve or posix_spawn with fixed arguments." },
  { id: "c-format", severity: "High", languages: ["c"], title: "Variable used as a format string",
    pattern: /(^|[^.\w>])(printf\s*\(\s*|syslog\s*\(\s*\w+\s*,\s*)[a-z_]\w*\s*\)/, fix: "Use printf(\"%s\", value)." },

  // Rust, Swift, Dart, Elixir
  { id: "rust-unsafe", severity: "Low", languages: ["rust"], title: "Unsafe block",
    pattern: /\bunsafe\s*(\{|fn\b|impl\b)/, fix: "Review the block's memory safety by hand." },
  { id: "rust-shell", severity: "High", languages: ["rust"], title: "Runs a shell command",
    pattern: /Command::new\s*\(\s*"(sh|bash|cmd|powershell)(\.exe)?"/, fix: "Call the program directly with .arg()." },
  { id: "swift-webview-script", severity: "Medium", languages: ["swift"], title: "Web view runs built-up script",
    pattern: /evaluateJavaScript\s*\(\s*"[^"]*\\\(/, fix: "Use callAsyncJavaScript with arguments." },
  { id: "dart-tls", severity: "High", languages: ["dart"], title: "Accepts any TLS certificate",
    pattern: /badCertificateCallback\s*=.*(=>\s*true|return\s+true)/, fix: "Keep certificate checks on." },
  { id: "elixir-eval", severity: "High", languages: ["elixir"], title: "Executes text as code",
    pattern: /\bCode\.eval_(string|quoted|file)\b/, fix: "Use explicit parsing." },
  { id: "elixir-deserialize", severity: "High", languages: ["elixir"], title: "Unsafe deserialization",
    pattern: /:erlang\.binary_to_term\s*\((?!.*:safe)/, fix: "Pass [:safe], or use JSON." },

  // Perl, R, Lua
  { id: "perl-eval", severity: "High", languages: ["perl"], title: "Executes text as code",
    pattern: /\beval\s*\(?\s*["$]/, fix: "Use eval { } blocks for errors, never for text." },
  { id: "perl-shell", severity: "High", languages: ["perl"], title: "Shell command with inserted values",
    pattern: /(\b(system|exec)[\s(]+"|`)[^"`]*\$\w/, fix: "Use the list form: system($cmd, @args)." },
  { id: "r-eval", severity: "High", languages: ["r"], title: "Executes text as code",
    pattern: /\beval\s*\(\s*(parse|str2lang)\s*\(/, fix: "Use explicit parsing." },
  { id: "r-shell", severity: "High", languages: ["r"], title: "Shell command built from strings",
    pattern: /\b(system|shell)\s*\(\s*paste0?\s*\(/, fix: "Use system2 with an args vector." },
  { id: "lua-exec", severity: "High", languages: ["lua"], title: "Runs a command or text as code",
    pattern: /\bos\.execute\s*\(|\bio\.popen\s*\(|\bloadstring\s*\(/, fix: "Avoid it, or allow only fixed values." },

  // Solidity
  { id: "solidity-tx-origin", severity: "High", languages: ["solidity"], title: "Permission check on tx.origin",
    pattern: /\btx\.origin\b/, fix: "Use msg.sender." },
  { id: "solidity-delegatecall", severity: "High", languages: ["solidity"], title: "Runs another contract's code",
    pattern: /\.delegatecall\s*[({]|\bselfdestruct\s*\(/, fix: "Allow only fixed, trusted targets." },

  // Shell and PowerShell
  { id: "shell-pipe-to-shell", severity: "High", languages: ["shell", "docker", "workflow"], title: "Runs a downloaded script directly",
    pattern: /\b(curl|wget)\b[^|;]*\|\s*(sudo\s+)?(ba|z|k)?sh\b/, fix: "Download, verify a checksum, then run." },
  { id: "shell-eval", severity: "Medium", languages: ["shell"], title: "Executes text as code",
    pattern: /(^|[;&|]\s*|\s)eval\s+["'$`]/, fix: "Use arrays for commands instead of eval." },
  { id: "powershell-iex", severity: "High", languages: ["powershell"], title: "Executes text as code",
    pattern: /\b(Invoke-Expression|iex)\b/i, fix: "Call commands directly with parameters." },

  // Several languages
  { id: "tls-disabled", severity: "High", languages: ["python", "javascript", "go", "ruby", "php", "csharp", "c", "rust", "shell"], title: "TLS verification turned off",
    pattern: /\bverify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\W+0|InsecureSkipVerify\s*:\s*true|VERIFY_NONE|CURLOPT_SSL_VERIFY(PEER|HOST)\s*,\s*(false|0)|DangerousAcceptAnyServerCertificateValidator|danger_accept_invalid_certs\s*\(\s*true|\bcurl\s+(.*\s)?(-k|--insecure)\b/, fix: "Keep certificate checks on." },
  { id: "weak-hash", severity: "Low", languages: ["python", "javascript", "java", "kotlin", "scala", "go", "ruby", "csharp"], title: "Weak hash (MD5 or SHA-1)",
    pattern: /\bhashlib\.(md5|sha1)\b|createHash\s*\(\s*["'](md5|sha1)["']|MessageDigest\.getInstance\s*\(\s*"(MD5|SHA-?1)"|\b(md5|sha1)\.(New|Sum)\s*\(|Digest::(MD5|SHA1)\b|\b(MD5|SHA1)\.Create\s*\(/i, fix: "Use SHA-256, or bcrypt/argon2 for passwords." },
  { id: "deletes-files", severity: "Medium", languages: ["python", "javascript", "go"], title: "Deletes files (review before exposing to agents)",
    pattern: /\bshutil\.rmtree\s*\(|\bos\.(remove|unlink|RemoveAll)\s*\(|\bfs\.(rm|unlink)\w*\s*\(/, fix: "Require confirmation and restrict the paths." },

  // Docker, Terraform, Kubernetes, GitHub Actions
  { id: "docker-unpinned", severity: "Low", languages: ["docker"], title: "Base image uses the latest tag",
    pattern: /^\s*FROM\s+(--platform=\S+\s+)?\S+:latest\b/i, fix: "Pin a version or digest." },
  { id: "docker-remote-add", severity: "Medium", languages: ["docker"], title: "Adds a remote file unverified",
    pattern: /^\s*ADD\s+(?!.*--checksum)(--\S+\s+)*https?:\/\//i, fix: "Use ADD --checksum, or COPY a vetted file." },
  { id: "terraform-open-network", severity: "Medium", languages: ["terraform"], title: "Open to the whole internet (fine for outbound rules)",
    pattern: /cidr_(blocks|ipv4|ipv6)\s*=.*"(0\.0\.0\.0\/0|::\/0)"/, fix: "Limit inbound rules to known address ranges." },
  { id: "terraform-public", severity: "High", languages: ["terraform"], title: "Publicly accessible resource",
    pattern: /publicly_accessible\s*=\s*true|acl\s*=\s*"public-read(-write)?"/, fix: "Make the resource private." },
  { id: "terraform-iam-wildcard", severity: "Medium", languages: ["terraform"], title: "Policy allows everything",
    pattern: /"?\b(actions?|resources?)"?\s*[=:]\s*\[?\s*"\*"/i, fix: "List only the actions and resources needed." },
  { id: "kubernetes-privileged", severity: "High", languages: ["yaml"], title: "Container has host-level access",
    pattern: /^\s*-?\s*(privileged|hostNetwork|hostPID|hostIPC|allowPrivilegeEscalation)\s*:\s*true\b/, fix: "Remove it, or grant only the capability needed." },
  { id: "workflow-injection", severity: "High", languages: ["workflow"], title: "Untrusted text inserted into a workflow",
    pattern: /^(?!\s*(-\s*)?(if|[A-Z][A-Z0-9_]*)\s*:).*\$\{\{[^}]*(github\.event\.(issue|pull_request|comment|review|discussion)\.(title|body|head\.ref)|github\.head_ref)/, fix: "Pass it through env and quote the variable." },
  { id: "workflow-target", severity: "Medium", languages: ["workflow"], title: "Workflow for outside pull requests has secrets",
    pattern: /\bpull_request_target\b/, fix: "Use pull_request, or never check out the pull request's code." },
  { id: "workflow-unpinned", severity: "Low", languages: ["workflow"], title: "Action follows a moving branch",
    pattern: /uses:\s*["']?[^\s@]+@(main|master|latest|dev|develop)\b/, fix: "Pin the action to a commit SHA." }
];
