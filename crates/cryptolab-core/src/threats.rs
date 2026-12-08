//! Threat-model knowledge base for the Threat Map tab.
//!
//! Everything in here is **pure static data** (`&'static` structs living in the binary)
//! plus a few small helper functions that sort, filter and aggregate it.
//! No GUI code lives here — the app crate only reads it.
//!
//! Model in one sentence: for each [`Target`] (Bank, E-commerce, …) we list the
//! assets worth protecting and the top [`Attack`]s against it. Every attack gets a
//! likelihood (1–5) and an impact (1–5); its risk score is `likelihood × impact`
//! (1..=25), the classic 5×5 risk matrix. Each attack points at defenses in the
//! shared [`DEFENSES`] catalog by a short string id (e.g. `"passkeys"`).
//!
//! The scores are **illustrative, for education** — not a formal risk assessment.
//! MITRE ATT&CK technique IDs are only included where the mapping is well established.

/// Shown in the GUI next to every score.
pub const DISCLAIMER: &str = "Scores are illustrative, for education only — not a formal risk assessment. \
Real likelihood and impact depend on your organization, controls and threat intelligence.";

// ---------------------------------------------------------------------------
// Basic enums
// ---------------------------------------------------------------------------

/// What kind of system we are threat-modelling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Target {
    Bank,
    ECommerce,
    Laptop,
    Phone,
    Email,
}

impl Target {
    /// All targets in display order.
    pub const ALL: [Target; 5] = [
        Target::Bank,
        Target::ECommerce,
        Target::Laptop,
        Target::Phone,
        Target::Email,
    ];

    /// Human-readable name.
    pub fn label(self) -> &'static str {
        match self {
            Target::Bank => "Bank",
            Target::ECommerce => "E-commerce",
            Target::Laptop => "Laptop",
            Target::Phone => "Phone",
            Target::Email => "Email",
        }
    }
}

/// Broad family an attack belongs to (used for colors and the bar chart).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Category {
    PhishingSocial,
    Credential,
    Malware,
    Network,
    SupplyChain,
    Fraud,
    Physical,
    CryptoQuantum,
    AiDriven,
}

impl Category {
    /// All categories in display order.
    pub const ALL: [Category; 9] = [
        Category::PhishingSocial,
        Category::Credential,
        Category::Malware,
        Category::Network,
        Category::SupplyChain,
        Category::Fraud,
        Category::Physical,
        Category::CryptoQuantum,
        Category::AiDriven,
    ];

    /// Full label.
    pub fn label(self) -> &'static str {
        match self {
            Category::PhishingSocial => "Phishing/Social",
            Category::Credential => "Credential",
            Category::Malware => "Malware",
            Category::Network => "Network",
            Category::SupplyChain => "Supply chain",
            Category::Fraud => "Fraud",
            Category::Physical => "Physical",
            Category::CryptoQuantum => "Crypto/Quantum",
            Category::AiDriven => "AI-driven",
        }
    }

    /// Short label (fits under a bar in a small chart).
    pub fn short(self) -> &'static str {
        match self {
            Category::PhishingSocial => "Phish",
            Category::Credential => "Cred",
            Category::Malware => "Malw",
            Category::Network => "Net",
            Category::SupplyChain => "Supply",
            Category::Fraud => "Fraud",
            Category::Physical => "Phys",
            Category::CryptoQuantum => "Quant",
            Category::AiDriven => "AI",
        }
    }

    /// Position in [`Category::ALL`] (handy for array indexing).
    pub fn index(self) -> usize {
        Category::ALL.iter().position(|c| *c == self).unwrap_or(0)
    }
}

/// Qualitative band for a 1..=25 risk score.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RiskLevel {
    Low,
    Medium,
    High,
    Critical,
}

impl RiskLevel {
    /// Bands used by many 5×5 matrices: 1–4 low, 5–9 medium, 10–15 high, 16–25 critical.
    pub fn from_score(score: u8) -> RiskLevel {
        match score {
            0..=4 => RiskLevel::Low,
            5..=9 => RiskLevel::Medium,
            10..=15 => RiskLevel::High,
            _ => RiskLevel::Critical,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            RiskLevel::Low => "Low",
            RiskLevel::Medium => "Medium",
            RiskLevel::High => "High",
            RiskLevel::Critical => "Critical",
        }
    }
}

// ---------------------------------------------------------------------------
// Structs
// ---------------------------------------------------------------------------

/// One entry of the defense catalog.
#[derive(Debug)]
pub struct Defense {
    /// Short stable id that attacks refer to, e.g. `"passkeys"`.
    pub id: &'static str,
    /// Display name.
    pub name: &'static str,
    /// What it stops / why it helps, in one line.
    pub stops: &'static str,
    /// Relevant standards, specs or well-known implementations.
    pub standards: &'static [&'static str],
}

/// One attack against a target.
#[derive(Debug)]
pub struct Attack {
    pub name: &'static str,
    pub category: Category,
    /// 1 (rare) ..= 5 (almost certain).
    pub likelihood: u8,
    /// 1 (minor) ..= 5 (severe).
    pub impact: u8,
    /// True when AI meaningfully scales or enables the attack.
    pub ai_driven: bool,
    pub description: &'static str,
    /// MITRE ATT&CK technique IDs (only well-established mappings; may be empty).
    pub attack_ids: &'static [&'static str],
    /// Ids into [`DEFENSES`], most important first.
    pub defenses: &'static [&'static str],
}

impl Attack {
    /// Risk score = likelihood × impact, in 1..=25.
    pub fn risk(&self) -> u8 {
        self.likelihood * self.impact
    }

    /// Qualitative band of [`Attack::risk`].
    pub fn level(&self) -> RiskLevel {
        RiskLevel::from_score(self.risk())
    }

    /// Is this the quantum "harvest now, decrypt later" threat?
    pub fn is_hndl(&self) -> bool {
        self.category == Category::CryptoQuantum && self.name.contains("Harvest now")
    }

    /// Resolve the defense ids into catalog entries (unknown ids are skipped).
    pub fn defense_entries(&self) -> Vec<&'static Defense> {
        self.defenses.iter().filter_map(|id| defense(id)).collect()
    }
}

/// Everything we know about one target.
#[derive(Debug)]
pub struct TargetProfile {
    pub target: Target,
    /// One-line summary of the target.
    pub summary: &'static str,
    /// What we are protecting.
    pub assets: &'static [&'static str],
    /// Top attacks (8–10 each).
    pub attacks: &'static [Attack],
}

/// One line of a target's prioritized defense plan.
#[derive(Debug)]
pub struct PlanItem {
    pub defense: &'static Defense,
    /// Sum of the risk scores of all attacks this defense helps against.
    pub covered_risk: u32,
    /// Names of those attacks.
    pub covers: Vec<&'static str>,
}

// ---------------------------------------------------------------------------
// Helper functions
// ---------------------------------------------------------------------------

/// Look up a defense by id.
pub fn defense(id: &str) -> Option<&'static Defense> {
    DEFENSES.iter().find(|d| d.id == id)
}

/// The profile for a target.
pub fn profile(target: Target) -> &'static TargetProfile {
    // TARGETS is written in the same order as Target::ALL; fall back to a search to be safe.
    TARGETS.iter().find(|p| p.target == target).unwrap_or(&TARGETS[0])
}

/// Attacks for a target sorted by risk (highest first; ties broken by impact, then name).
/// With `ai_only`, only AI-driven attacks are returned.
pub fn attacks_by_risk(target: Target, ai_only: bool) -> Vec<&'static Attack> {
    let mut v: Vec<&'static Attack> = profile(target)
        .attacks
        .iter()
        .filter(|a| !ai_only || a.ai_driven)
        .collect();
    v.sort_by(|a, b| {
        b.risk()
            .cmp(&a.risk())
            .then(b.impact.cmp(&a.impact))
            .then(a.name.cmp(b.name))
    });
    v
}

/// Total risk per category for a target, in [`Category::ALL`] order.
pub fn risk_by_category(target: Target) -> [u32; 9] {
    let mut out = [0u32; 9];
    for a in profile(target).attacks {
        out[a.category.index()] += a.risk() as u32;
    }
    out
}

/// Deduplicated defense plan: every defense referenced by the target's attacks,
/// ranked by how much total risk it covers (then by number of attacks covered).
pub fn defense_plan(target: Target) -> Vec<PlanItem> {
    let mut plan: Vec<PlanItem> = Vec::new();
    for a in profile(target).attacks {
        for d in a.defense_entries() {
            match plan.iter_mut().find(|p| p.defense.id == d.id) {
                Some(p) => {
                    p.covered_risk += a.risk() as u32;
                    p.covers.push(a.name);
                }
                None => plan.push(PlanItem {
                    defense: d,
                    covered_risk: a.risk() as u32,
                    covers: vec![a.name],
                }),
            }
        }
    }
    plan.sort_by(|x, y| {
        y.covered_risk
            .cmp(&x.covered_risk)
            .then(y.covers.len().cmp(&x.covers.len()))
            .then(x.defense.name.cmp(y.defense.name))
    });
    plan
}

/// Total risk of all attacks on a target (denominator for "% of risk covered").
pub fn total_risk(target: Target) -> u32 {
    profile(target).attacks.iter().map(|a| a.risk() as u32).sum()
}

// ---------------------------------------------------------------------------
// Defense catalog
// ---------------------------------------------------------------------------

/// The shared defense catalog.
pub static DEFENSES: &[Defense] = &[
    Defense {
        id: "passkeys",
        name: "Passkeys (FIDO2/WebAuthn)",
        stops: "Phishing and credential stuffing: the key is bound to the real site's origin and there is no password to steal or reuse.",
        standards: &[
            "FIDO2 / CTAP2",
            "W3C WebAuthn",
            "NIST SP 800-63B (AAL3 with hardware keys)",
        ],
    },
    Defense {
        id: "phish_mfa",
        name: "Phishing-resistant MFA",
        stops: "Account takeover via stolen passwords, OTP relay and push-bombing (no codes to read out or approve blindly).",
        standards: &[
            "FIDO2 security keys",
            "Smart cards / PIV",
            "CISA phishing-resistant MFA guidance",
            "NIST SP 800-63B",
        ],
    },
    Defense {
        id: "pq_tls",
        name: "Hybrid post-quantum TLS",
        stops: "Harvest-now-decrypt-later on traffic: session keys need both classical X25519 and ML-KEM to be broken.",
        standards: &[
            "TLS 1.3 (RFC 8446)",
            "X25519MLKEM768 hybrid key exchange",
            "FIPS 203 (ML-KEM)",
        ],
    },
    Defense {
        id: "hsm_kms",
        name: "HSM / KMS key custody",
        stops: "Key theft and insider misuse: private keys never leave tamper-resistant hardware; use is logged and policy-gated.",
        standards: &["FIPS 140-3 (Level 3)", "PKCS#11", "PCI HSM"],
    },
    Defense {
        id: "bot_mgmt",
        name: "Rate limiting + bot management",
        stops: "Automated credential stuffing, card testing, scraping and scalping bots.",
        standards: &[
            "OWASP Automated Threats (OAT)",
            "Device / behavioural fingerprinting",
            "Progressive challenges",
        ],
    },
    Defense {
        id: "fraud_scoring",
        name: "Fraud / risk scoring",
        stops: "Suspicious logins and payments that look valid: scores device, behaviour, velocity and payee risk in real time.",
        standards: &[
            "PSD2 SCA + transaction risk analysis",
            "EMV 3-D Secure 2",
            "Behavioural biometrics",
        ],
    },
    Defense {
        id: "sbom_signing",
        name: "SBOM + code signing",
        stops: "Tampered builds and malicious dependencies: know what you ship and verify who built it.",
        standards: &[
            "SPDX / CycloneDX SBOM",
            "Sigstore (cosign)",
            "SLSA v1.0 provenance",
            "NIST SSDF (SP 800-218)",
        ],
    },
    Defense {
        id: "dmarc",
        name: "DMARC / DKIM / SPF + BIMI",
        stops: "Exact-domain spoofing of your brand in email; BIMI shows a verified logo for authenticated mail.",
        standards: &[
            "DMARC (RFC 7489) p=reject",
            "DKIM (RFC 6376)",
            "SPF (RFC 7208)",
            "BIMI",
            "MTA-STS (RFC 8461)",
        ],
    },
    Defense {
        id: "fde",
        name: "Full-disk / device encryption",
        stops: "Data exposure from lost or stolen devices and pulled drives.",
        standards: &[
            "BitLocker / FileVault 2",
            "AES-XTS (IEEE 1619, NIST SP 800-38E)",
            "iOS Data Protection / Android FBE",
        ],
    },
    Defense {
        id: "secure_boot",
        name: "Secure boot + TPM",
        stops: "Bootkits and evil-maid tampering: only signed boot code runs; disk keys are sealed to a healthy boot state.",
        standards: &[
            "UEFI Secure Boot",
            "TPM 2.0 measured boot",
            "Apple Secure Enclave / Android Verified Boot",
        ],
    },
    Defense {
        id: "mdm",
        name: "MDM / device management",
        stops: "Unmanaged, unpatched or jailbroken devices; enables remote wipe and app allow-lists.",
        standards: &["Apple MDM / Android Enterprise", "Microsoft Intune", "CIS Benchmarks"],
    },
    Defense {
        id: "edr",
        name: "EDR (endpoint detection & response)",
        stops: "Malware, ransomware and hands-on-keyboard intrusions on endpoints, with rollback and isolation.",
        standards: &["MITRE ATT&CK-mapped detections", "NIST SP 800-61 incident handling"],
    },
    Defense {
        id: "zero_trust",
        name: "Zero trust access",
        stops: "Lateral movement and abuse of stolen sessions: every request is authenticated, device-checked and least-privilege.",
        standards: &["NIST SP 800-207", "CISA Zero Trust Maturity Model"],
    },
    Defense {
        id: "oob_callback",
        name: "Out-of-band verification for payments",
        stops: "CEO fraud, BEC and deepfake calls: confirm via a known number or second approver, never via the request itself.",
        standards: &[
            "Call back on a number already on file",
            "Dual approval (four-eyes) for payee changes",
            "Pre-agreed code words",
        ],
    },
    Defense {
        id: "liveness",
        name: "Liveness / deepfake detection",
        stops: "Replayed or synthetic faces and voices during onboarding and remote identity checks.",
        standards: &[
            "ISO/IEC 30107-3 presentation attack detection",
            "Injection-attack detection for video/voice",
        ],
    },
    Defense {
        id: "least_priv",
        name: "Least privilege",
        stops: "Blast radius: a compromised account, app or AI agent can only touch what it truly needs.",
        standards: &["NIST SP 800-53 AC-6", "CIS Controls 5 & 6", "Just-in-time admin"],
    },
    Defense {
        id: "patching",
        name: "Fast patching",
        stops: "Exploitation of known vulnerabilities in OS, browsers, apps and servers.",
        standards: &["CISA KEV catalog prioritization", "CIS Control 7", "Automatic updates"],
    },
    Defense {
        id: "backups",
        name: "3-2-1 backups (immutable/offline)",
        stops: "Ransomware and destructive attacks: you can restore without paying.",
        standards: &[
            "3 copies, 2 media, 1 offsite/offline",
            "Immutable (WORM) storage",
            "Regular restore tests",
        ],
    },
    Defense {
        id: "aes_gcm",
        name: "AES-256-GCM encryption",
        stops: "Reading or silently modifying stored and transmitted data (authenticated encryption; 256-bit keys keep a margin against Grover).",
        standards: &["FIPS 197 (AES)", "NIST SP 800-38D (GCM)"],
    },
    Defense {
        id: "pqc_migration",
        name: "ML-KEM / ML-DSA / SLH-DSA migration",
        stops: "Future quantum attacks on RSA/ECC key exchange and signatures (Shor's algorithm).",
        standards: &[
            "FIPS 203 (ML-KEM)",
            "FIPS 204 (ML-DSA)",
            "FIPS 205 (SLH-DSA)",
            "NSA CNSA 2.0 timeline",
        ],
    },
    Defense {
        id: "crypto_agility",
        name: "Crypto inventory + crypto-agility",
        stops: "Not knowing where RSA/ECC is used: inventory first, then swap algorithms without redesigns.",
        standards: &["CycloneDX CBOM", "NIST NCCoE SP 1800-38 (Migration to PQC)"],
    },
    Defense {
        id: "awareness",
        name: "Security awareness + easy reporting",
        stops: "Social engineering: people recognise pressure tactics and report quickly (one-click report button).",
        standards: &["NIST SP 800-50", "Phishing simulations"],
    },
    Defense {
        id: "email_filter",
        name: "Email filtering + sandboxing",
        stops: "Malicious links and attachments before they reach the inbox; time-of-click URL checks.",
        standards: &[
            "Attachment detonation sandbox",
            "URL rewriting / time-of-click",
            "Lookalike-domain detection",
        ],
    },
    Defense {
        id: "ai_guardrails",
        name: "AI assistant guardrails",
        stops: "Prompt injection: untrusted content cannot silently trigger tools, send data or change settings.",
        standards: &[
            "OWASP Top 10 for LLM Apps (LLM01)",
            "MITRE ATLAS",
            "Human confirmation for side-effects",
        ],
    },
    Defense {
        id: "sim_lock",
        name: "Carrier PIN / SIM-swap protection",
        stops: "Attackers porting your number to steal SMS codes.",
        standards: &[
            "Carrier port-out PIN / number lock",
            "Avoid SMS OTP (restricted in NIST SP 800-63B)",
        ],
    },
    Defense {
        id: "app_store",
        name: "Official app stores + app vetting",
        stops: "Trojanised and spyware apps from side-loading or fake stores.",
        standards: &["Google Play Protect", "Apple App Review", "OWASP MASVS"],
    },
    Defense {
        id: "waf",
        name: "WAF + secure coding",
        stops: "Injection and other web-app exploits against public-facing services.",
        standards: &["OWASP Top 10", "OWASP ASVS", "PCI DSS 4.0 Req. 6"],
    },
    Defense {
        id: "csp_sri",
        name: "CSP + SRI on payment pages",
        stops: "Web skimming (Magecart): unauthorised or modified scripts cannot load on checkout.",
        standards: &[
            "W3C Content Security Policy",
            "Subresource Integrity",
            "PCI DSS 4.0 Req. 6.4.3 & 11.6.1",
        ],
    },
    Defense {
        id: "tokenization",
        name: "Payment tokenisation + 3-D Secure",
        stops: "Stolen card data being reusable; adds issuer authentication for risky payments.",
        standards: &["EMV Payment Tokenisation", "EMV 3-D Secure 2", "PCI DSS 4.0"],
    },
    Defense {
        id: "ddos",
        name: "DDoS protection",
        stops: "Volumetric and application-layer floods that take services offline.",
        standards: &[
            "CDN / anycast scrubbing",
            "BCP 38 ingress filtering",
            "Autoscaling + rate limits",
        ],
    },
    Defense {
        id: "password_manager",
        name: "Password manager + unique passwords",
        stops: "Password reuse (fuel for credential stuffing) and typing passwords into lookalike sites.",
        standards: &[
            "NIST SP 800-63B breached-password checks",
            "Autofill only on the exact domain",
        ],
    },
    Defense {
        id: "kyc_idv",
        name: "Identity verification (KYC)",
        stops: "Synthetic and stolen identities opening accounts or taking loans.",
        standards: &[
            "NIST SP 800-63A (IAL2)",
            "FATF customer due diligence",
            "Document + data-source cross-checks",
        ],
    },
    Defense {
        id: "device_lock",
        name: "Strong lock screen + remote wipe",
        stops: "Data access on lost/stolen devices; hardware-backed biometrics with a strong passcode.",
        standards: &[
            "Secure Enclave / Android StrongBox",
            "Find My / Find My Device remote wipe",
            "Stolen Device Protection",
        ],
    },
    Defense {
        id: "trusted_net",
        name: "Trusted networks + HSTS / always-on VPN",
        stops: "Rogue Wi-Fi and adversary-in-the-middle downgrades.",
        standards: &["HSTS (RFC 6797) + preload", "WPA3", "Always-on VPN"],
    },
    Defense {
        id: "monitoring",
        name: "Logging + anomaly detection (SIEM)",
        stops: "Slow, quiet abuse: impossible travel, new mailbox rules, unusual data access.",
        standards: &["NIST SP 800-92 log management", "ATT&CK-based detections", "UEBA"],
    },
];

// ---------------------------------------------------------------------------
// Target profiles
// ---------------------------------------------------------------------------

/// The five target profiles, in [`Target::ALL`] order.
pub static TARGETS: &[TargetProfile] = &[
    // ------------------------------------------------------------------ Bank
    TargetProfile {
        target: Target::Bank,
        summary: "Online/mobile banking, call center, payment rails and core banking systems.",
        assets: &[
            "Customer accounts and balances",
            "Payment systems (wires, cards, instant payments)",
            "Customer identity data (KYC records)",
            "Signing and PIN keys in HSMs",
            "Long-lived confidential traffic",
            "Trust & regulatory standing",
        ],
        attacks: &[
            Attack {
                name: "AI-written spear-phishing of customers & staff",
                category: Category::PhishingSocial,
                likelihood: 5,
                impact: 4,
                ai_driven: true,
                description: "LLMs write fluent, personalised lures in any language at massive scale, removing the typos that used to give phishing away. Targets online-banking logins and staff credentials.",
                attack_ids: &["T1566", "T1566.002", "T1598"],
                defenses: &["passkeys", "phish_mfa", "dmarc", "email_filter", "awareness"],
            },
            Attack {
                name: "Credential stuffing by AI-tuned bots",
                category: Category::Credential,
                likelihood: 5,
                impact: 4,
                ai_driven: true,
                description: "Leaked username/password pairs are replayed against online banking by bots that rotate residential IPs and mimic human typing to evade detection.",
                attack_ids: &["T1110.004", "T1078"],
                defenses: &["passkeys", "bot_mgmt", "phish_mfa", "fraud_scoring", "password_manager"],
            },
            Attack {
                name: "Deepfake voice vs. bank call center",
                category: Category::Fraud,
                likelihood: 4,
                impact: 4,
                ai_driven: true,
                description: "A cloned customer voice (from seconds of public audio) passes voice-ID or social-engineers agents into resetting credentials or adding a payee.",
                attack_ids: &["T1566.004", "T1656"],
                defenses: &["oob_callback", "liveness", "fraud_scoring", "passkeys"],
            },
            Attack {
                name: "Deepfake CEO video call ordering a wire",
                category: Category::Fraud,
                likelihood: 3,
                impact: 5,
                ai_driven: true,
                description: "Staff join a video call where 'executives' are real-time deepfakes and are pressured into an urgent, confidential transfer.",
                attack_ids: &["T1656", "T1657"],
                defenses: &["oob_callback", "awareness", "least_priv"],
            },
            Attack {
                name: "Synthetic identity loan & account fraud",
                category: Category::Fraud,
                likelihood: 4,
                impact: 4,
                ai_driven: true,
                description: "AI generates consistent fake people (faces, documents, histories) mixing real and fake data; they build credit, then 'bust out' with maximum loans.",
                attack_ids: &[],
                defenses: &["kyc_idv", "liveness", "fraud_scoring"],
            },
            Attack {
                name: "Ransomware on core banking",
                category: Category::Malware,
                likelihood: 3,
                impact: 5,
                ai_driven: false,
                description: "Intruders enter via an exposed service or stolen VPN account, spread, steal data and encrypt servers to halt operations.",
                attack_ids: &["T1486", "T1190", "T1078"],
                defenses: &["backups", "edr", "patching", "zero_trust", "least_priv"],
            },
            Attack {
                name: "Banking trojan / man-in-the-browser",
                category: Category::Malware,
                likelihood: 3,
                impact: 4,
                ai_driven: false,
                description: "Malware on the customer's device injects into the banking session, captures input and silently changes payee details.",
                attack_ids: &["T1185", "T1056"],
                defenses: &["fraud_scoring", "oob_callback", "passkeys", "edr"],
            },
            Attack {
                name: "Third-party / software supply-chain compromise",
                category: Category::SupplyChain,
                likelihood: 3,
                impact: 5,
                ai_driven: false,
                description: "A trusted vendor, library or update is compromised and delivers attacker code inside the bank's perimeter.",
                attack_ids: &["T1195", "T1195.002"],
                defenses: &["sbom_signing", "zero_trust", "least_priv", "monitoring"],
            },
            Attack {
                name: "Insider misuse of payment keys",
                category: Category::Credential,
                likelihood: 2,
                impact: 5,
                ai_driven: false,
                description: "A privileged insider (or stolen admin account) uses signing/PIN keys or payment systems to move money.",
                attack_ids: &["T1078"],
                defenses: &["hsm_kms", "least_priv", "oob_callback", "monitoring"],
            },
            Attack {
                name: "Harvest now, decrypt later (quantum)",
                category: Category::CryptoQuantum,
                likelihood: 3,
                impact: 5,
                ai_driven: false,
                description: "Adversaries record encrypted traffic and archives today, planning to break the RSA/ECDH key exchange once a large quantum computer exists. Bank data must stay secret for decades.",
                attack_ids: &["T1040"],
                defenses: &["pq_tls", "pqc_migration", "crypto_agility", "hsm_kms"],
            },
        ],
    },
    // ------------------------------------------------------------ E-commerce
    TargetProfile {
        target: Target::ECommerce,
        summary: "Online store: web front-end, checkout, customer accounts, payment integration.",
        assets: &[
            "Customer accounts and stored payment methods",
            "Checkout page and card data in transit",
            "Customer PII and order history",
            "Inventory, pricing and promotions",
            "Site availability (revenue per minute)",
        ],
        attacks: &[
            Attack {
                name: "Account takeover via AI-driven credential stuffing",
                category: Category::Credential,
                likelihood: 5,
                impact: 3,
                ai_driven: true,
                description: "Bots replay leaked passwords at scale, solving challenges and mimicking humans, then drain gift cards, loyalty points and saved cards.",
                attack_ids: &["T1110.004", "T1078"],
                defenses: &["bot_mgmt", "passkeys", "phish_mfa", "fraud_scoring", "password_manager"],
            },
            Attack {
                name: "Magecart web skimming",
                category: Category::SupplyChain,
                likelihood: 4,
                impact: 5,
                ai_driven: false,
                description: "A compromised third-party script (analytics, chat widget) is modified to copy card details from the checkout page.",
                attack_ids: &["T1195"],
                defenses: &["csp_sri", "sbom_signing", "tokenization", "monitoring"],
            },
            Attack {
                name: "AI-assisted payment fraud & synthetic identities",
                category: Category::Fraud,
                likelihood: 5,
                impact: 3,
                ai_driven: true,
                description: "Card testing and fraudulent orders from AI-generated identities with realistic names, addresses and behaviour; chargebacks hit the merchant.",
                attack_ids: &["T1657"],
                defenses: &["fraud_scoring", "tokenization", "bot_mgmt", "kyc_idv"],
            },
            Attack {
                name: "AI-generated fake storefronts & brand phishing",
                category: Category::PhishingSocial,
                likelihood: 4,
                impact: 3,
                ai_driven: true,
                description: "Convincing clone shops and 'order problem' emails generated in minutes steal logins and card numbers from your customers.",
                attack_ids: &["T1566", "T1598"],
                defenses: &["dmarc", "passkeys", "awareness"],
            },
            Attack {
                name: "AI-assisted vulnerability discovery & web exploits",
                category: Category::AiDriven,
                likelihood: 4,
                impact: 5,
                ai_driven: true,
                description: "Attackers use AI to scan, fuzz and write exploits for injection and logic bugs faster, shrinking the time between disclosure and attack.",
                attack_ids: &["T1190", "T1595.002", "T1587.004"],
                defenses: &["waf", "patching", "least_priv", "aes_gcm", "monitoring"],
            },
            Attack {
                name: "Malicious open-source dependency",
                category: Category::SupplyChain,
                likelihood: 3,
                impact: 5,
                ai_driven: false,
                description: "A typosquatted or hijacked package in the build pulls attacker code into production.",
                attack_ids: &["T1195.001"],
                defenses: &["sbom_signing", "least_priv", "patching"],
            },
            Attack {
                name: "Session cookie theft (infostealers)",
                category: Category::Credential,
                likelihood: 4,
                impact: 4,
                ai_driven: false,
                description: "Malware on a customer's or admin's PC steals logged-in session cookies, bypassing passwords and MFA entirely.",
                attack_ids: &["T1539"],
                defenses: &["zero_trust", "fraud_scoring", "edr", "monitoring"],
            },
            Attack {
                name: "DDoS and scalping bots",
                category: Category::Network,
                likelihood: 4,
                impact: 3,
                ai_driven: false,
                description: "Floods take the shop offline during peak sales, or bots buy up limited stock.",
                attack_ids: &["T1498", "T1499"],
                defenses: &["ddos", "bot_mgmt"],
            },
            Attack {
                name: "Prompt injection vs. AI shopping/support bot",
                category: Category::AiDriven,
                likelihood: 3,
                impact: 3,
                ai_driven: true,
                description: "Hidden instructions in product reviews or chat messages trick the AI assistant into leaking data, issuing refunds or giving false prices (MITRE ATLAS AML.T0051).",
                attack_ids: &[],
                defenses: &["ai_guardrails", "least_priv", "monitoring"],
            },
            Attack {
                name: "Harvest now, decrypt later (quantum)",
                category: Category::CryptoQuantum,
                likelihood: 2,
                impact: 4,
                ai_driven: false,
                description: "Recorded TLS traffic with customer PII could be decrypted later by a quantum computer; lower priority than for banks because most shop data loses value fast.",
                attack_ids: &["T1040"],
                defenses: &["pq_tls", "pqc_migration", "crypto_agility"],
            },
        ],
    },
    // ---------------------------------------------------------------- Laptop
    TargetProfile {
        target: Target::Laptop,
        summary: "A personal or work laptop: files, browser sessions, saved passwords, developer tools.",
        assets: &[
            "Local files and documents",
            "Browser sessions and saved passwords",
            "SSH/API keys and source code",
            "Device integrity (boot chain, OS)",
            "Backups",
        ],
        attacks: &[
            Attack {
                name: "AI-generated phishing delivering malware",
                category: Category::PhishingSocial,
                likelihood: 5,
                impact: 4,
                ai_driven: true,
                description: "Tailored emails or chats push a 'document' or fake update that installs malware.",
                attack_ids: &["T1566.001", "T1204"],
                defenses: &["email_filter", "edr", "awareness", "phish_mfa"],
            },
            Attack {
                name: "Infostealer malware",
                category: Category::Malware,
                likelihood: 5,
                impact: 4,
                ai_driven: false,
                description: "Cracked software or fake downloads steal browser passwords, cookies, crypto wallets and keys within seconds.",
                attack_ids: &["T1204", "T1555", "T1539"],
                defenses: &["edr", "passkeys", "password_manager", "least_priv", "patching"],
            },
            Attack {
                name: "Ransomware",
                category: Category::Malware,
                likelihood: 4,
                impact: 5,
                ai_driven: false,
                description: "Files are encrypted and often stolen first for double extortion.",
                attack_ids: &["T1486", "T1204"],
                defenses: &["backups", "edr", "patching", "least_priv"],
            },
            Attack {
                name: "AI-assisted malware & exploit development",
                category: Category::AiDriven,
                likelihood: 3,
                impact: 4,
                ai_driven: true,
                description: "AI helps attackers mutate malware to evade signatures and turn patches into working exploits faster.",
                attack_ids: &["T1587.001", "T1587.004", "T1027", "T1203"],
                defenses: &["edr", "patching", "least_priv", "secure_boot"],
            },
            Attack {
                name: "Prompt injection vs. AI coding agent / assistant",
                category: Category::AiDriven,
                likelihood: 3,
                impact: 4,
                ai_driven: true,
                description: "A web page, README or issue contains hidden instructions; an AI agent with shell or file access follows them and leaks keys or runs code (MITRE ATLAS AML.T0051).",
                attack_ids: &[],
                defenses: &["ai_guardrails", "least_priv", "edr"],
            },
            Attack {
                name: "Lost or stolen laptop",
                category: Category::Physical,
                likelihood: 4,
                impact: 4,
                ai_driven: false,
                description: "Without encryption, anyone can pull the drive and read every file and saved credential.",
                attack_ids: &[],
                defenses: &["fde", "secure_boot", "mdm", "device_lock", "backups"],
            },
            Attack {
                name: "Evil maid / bootkit / malicious USB",
                category: Category::Physical,
                likelihood: 2,
                impact: 4,
                ai_driven: false,
                description: "Brief physical access to tamper with the boot chain or plug in a malicious device.",
                attack_ids: &["T1200", "T1542.003"],
                defenses: &["secure_boot", "fde", "mdm"],
            },
            Attack {
                name: "Rogue Wi-Fi adversary-in-the-middle",
                category: Category::Network,
                likelihood: 3,
                impact: 3,
                ai_driven: false,
                description: "Fake hotspot in a café or hotel intercepts or redirects traffic and phishes captive-portal logins.",
                attack_ids: &["T1557"],
                defenses: &["trusted_net", "zero_trust", "pq_tls"],
            },
            Attack {
                name: "Malicious browser extension / poisoned update",
                category: Category::SupplyChain,
                likelihood: 3,
                impact: 4,
                ai_driven: false,
                description: "A popular extension is sold or hijacked, or a software update channel is compromised.",
                attack_ids: &["T1176", "T1195.002"],
                defenses: &["sbom_signing", "mdm", "least_priv"],
            },
            Attack {
                name: "Harvest now, decrypt later (quantum)",
                category: Category::CryptoQuantum,
                likelihood: 2,
                impact: 4,
                ai_driven: false,
                description: "VPN sessions and cloud-backup uploads recorded today could be decrypted once RSA/ECDH falls to a quantum computer.",
                attack_ids: &["T1040"],
                defenses: &["pq_tls", "pqc_migration", "aes_gcm", "crypto_agility"],
            },
        ],
    },
    // ----------------------------------------------------------------- Phone
    TargetProfile {
        target: Target::Phone,
        summary: "A smartphone: your phone number, messaging, authenticator apps, banking apps, photos.",
        assets: &[
            "Phone number (SMS codes, account recovery)",
            "Messages, photos and contacts",
            "Authenticator / passkey store",
            "Banking and payment apps",
            "Location and microphone",
        ],
        attacks: &[
            Attack {
                name: "AI-written smishing & messaging scams",
                category: Category::PhishingSocial,
                likelihood: 5,
                impact: 3,
                ai_driven: true,
                description: "Delivery, toll and bank 'alerts' plus long-running chat scams run by LLMs that hold natural conversations for weeks.",
                attack_ids: &["T1660"],
                defenses: &["passkeys", "phish_mfa", "awareness"],
            },
            Attack {
                name: "Deepfake voice call ('family emergency' / bank)",
                category: Category::Fraud,
                likelihood: 4,
                impact: 4,
                ai_driven: true,
                description: "A cloned voice of a relative or bank agent urgently asks for money or a one-time code.",
                attack_ids: &["T1566.004", "T1656"],
                defenses: &["oob_callback", "awareness"],
            },
            Attack {
                name: "SIM swap",
                category: Category::Credential,
                likelihood: 3,
                impact: 5,
                ai_driven: false,
                description: "The attacker convinces the carrier to move your number to their SIM and receives all SMS codes and recovery messages.",
                attack_ids: &["T1451"],
                defenses: &["sim_lock", "passkeys", "phish_mfa"],
            },
            Attack {
                name: "MFA push fatigue",
                category: Category::Credential,
                likelihood: 3,
                impact: 4,
                ai_driven: false,
                description: "With a stolen password, the attacker spams approval prompts until the user taps 'Approve'.",
                attack_ids: &["T1621"],
                defenses: &["phish_mfa", "passkeys"],
            },
            Attack {
                name: "Malicious / side-loaded apps",
                category: Category::Malware,
                likelihood: 3,
                impact: 4,
                ai_driven: false,
                description: "Fake banking or utility apps with overlay attacks and SMS-stealing permissions.",
                attack_ids: &[],
                defenses: &["app_store", "mdm", "patching"],
            },
            Attack {
                name: "Zero-click spyware exploit",
                category: Category::Malware,
                likelihood: 1,
                impact: 5,
                ai_driven: false,
                description: "Mercenary spyware compromises the phone via a message without any tap; rare but severe for journalists and executives (Lockdown Mode helps).",
                attack_ids: &[],
                defenses: &["patching", "mdm"],
            },
            Attack {
                name: "Lost/stolen phone & lock-screen bypass",
                category: Category::Physical,
                likelihood: 4,
                impact: 4,
                ai_driven: false,
                description: "A thief who watched you type your passcode can reset accounts and the passkey store.",
                attack_ids: &["T1461"],
                defenses: &["device_lock", "fde", "mdm"],
            },
            Attack {
                name: "Rogue Wi-Fi adversary-in-the-middle",
                category: Category::Network,
                likelihood: 3,
                impact: 3,
                ai_driven: false,
                description: "Evil-twin hotspots try to downgrade or intercept app traffic.",
                attack_ids: &["T1557"],
                defenses: &["trusted_net", "pq_tls"],
            },
            Attack {
                name: "Prompt injection vs. phone AI assistant",
                category: Category::AiDriven,
                likelihood: 3,
                impact: 3,
                ai_driven: true,
                description: "An incoming message or web page carries hidden instructions that the on-phone assistant follows when summarising or acting (MITRE ATLAS AML.T0051).",
                attack_ids: &[],
                defenses: &["ai_guardrails", "least_priv"],
            },
            Attack {
                name: "Harvest now, decrypt later (quantum)",
                category: Category::CryptoQuantum,
                likelihood: 2,
                impact: 4,
                ai_driven: false,
                description: "Recorded messaging traffic could be decrypted later; modern messengers already deploy hybrid PQ key exchange (e.g. Signal PQXDH, iMessage PQ3).",
                attack_ids: &["T1040"],
                defenses: &["pqc_migration", "pq_tls", "crypto_agility"],
            },
        ],
    },
    // ----------------------------------------------------------------- Email
    TargetProfile {
        target: Target::Email,
        summary: "A mailbox (personal or corporate): the key to password resets and business conversations.",
        assets: &[
            "Mailbox contents and attachments",
            "Account recovery for every other service",
            "Your domain's reputation (sender trust)",
            "Payment instructions in business email",
            "AI assistants with access to mail",
        ],
        attacks: &[
            Attack {
                name: "AI-written spear-phishing at scale",
                category: Category::PhishingSocial,
                likelihood: 5,
                impact: 4,
                ai_driven: true,
                description: "LLMs research targets on social media and write individual, context-aware emails — the cost of spear-phishing drops to near zero.",
                attack_ids: &["T1566", "T1566.002", "T1598"],
                defenses: &["email_filter", "passkeys", "dmarc", "awareness"],
            },
            Attack {
                name: "BEC with deepfake follow-up call",
                category: Category::Fraud,
                likelihood: 4,
                impact: 5,
                ai_driven: true,
                description: "A 'supplier' emails new bank details, then a cloned voice calls to confirm. Money goes to the attacker.",
                attack_ids: &["T1656", "T1657", "T1534"],
                defenses: &["oob_callback", "dmarc", "awareness"],
            },
            Attack {
                name: "AiTM phishing kit / session token theft",
                category: Category::Credential,
                likelihood: 4,
                impact: 5,
                ai_driven: false,
                description: "A reverse-proxy phishing page relays the real login, including OTP MFA, and steals the session cookie.",
                attack_ids: &["T1557", "T1539", "T1078"],
                defenses: &["passkeys", "phish_mfa", "zero_trust", "monitoring"],
            },
            Attack {
                name: "Password spraying vs. webmail",
                category: Category::Credential,
                likelihood: 4,
                impact: 4,
                ai_driven: false,
                description: "A few common passwords tried against many accounts, slowly, to stay under lockout thresholds.",
                attack_ids: &["T1110.003"],
                defenses: &["phish_mfa", "passkeys", "bot_mgmt", "password_manager"],
            },
            Attack {
                name: "Prompt injection vs. AI email assistant / agent",
                category: Category::AiDriven,
                likelihood: 4,
                impact: 4,
                ai_driven: true,
                description: "An email with hidden text tells your AI assistant to forward invoices, search for passwords or reply with data; the user never sees it (MITRE ATLAS AML.T0051).",
                attack_ids: &[],
                defenses: &["ai_guardrails", "least_priv", "monitoring"],
            },
            Attack {
                name: "Malicious attachments (ransomware delivery)",
                category: Category::Malware,
                likelihood: 4,
                impact: 5,
                ai_driven: false,
                description: "Macro documents, archives or HTML attachments start the malware chain.",
                attack_ids: &["T1566.001", "T1204", "T1486"],
                defenses: &["email_filter", "edr", "backups", "patching"],
            },
            Attack {
                name: "Domain spoofing & lookalike domains",
                category: Category::PhishingSocial,
                likelihood: 4,
                impact: 3,
                ai_driven: false,
                description: "Mail claiming to be from your exact domain, or from rn-icrosoft.com-style lookalikes.",
                attack_ids: &["T1566"],
                defenses: &["dmarc", "email_filter", "awareness"],
            },
            Attack {
                name: "Hidden forwarding rules",
                category: Category::Credential,
                likelihood: 3,
                impact: 4,
                ai_driven: false,
                description: "After takeover, attackers add an auto-forward rule and keep reading mail even after a password reset.",
                attack_ids: &["T1114.003"],
                defenses: &["monitoring", "least_priv", "zero_trust"],
            },
            Attack {
                name: "Compromised vendor mailbox (thread hijack)",
                category: Category::SupplyChain,
                likelihood: 3,
                impact: 4,
                ai_driven: false,
                description: "A real supplier's account is taken over and replies inside existing threads, so it passes DMARC.",
                attack_ids: &["T1566"],
                defenses: &["oob_callback", "email_filter", "awareness"],
            },
            Attack {
                name: "Harvest now, decrypt later (quantum)",
                category: Category::CryptoQuantum,
                likelihood: 3,
                impact: 4,
                ai_driven: false,
                description: "Mail relayed over classical TLS, and S/MIME or PGP messages encrypted to RSA/ECC keys, can be stored now and decrypted later.",
                attack_ids: &["T1040", "T1114"],
                defenses: &["pq_tls", "pqc_migration", "aes_gcm", "crypto_agility"],
            },
        ],
    },
];

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_target_has_a_profile_in_order() {
        assert_eq!(TARGETS.len(), Target::ALL.len());
        for (p, t) in TARGETS.iter().zip(Target::ALL) {
            assert_eq!(p.target, t);
            assert_eq!(profile(t).target, t);
            assert!(!p.assets.is_empty());
        }
    }

    #[test]
    fn every_target_has_8_to_10_attacks_and_2_ai() {
        for p in TARGETS {
            let n = p.attacks.len();
            assert!((8..=10).contains(&n), "{:?} has {n} attacks", p.target);
            let ai = p.attacks.iter().filter(|a| a.ai_driven).count();
            assert!(ai >= 2, "{:?} has only {ai} AI-driven attacks", p.target);
        }
    }

    #[test]
    fn every_defense_reference_resolves() {
        for p in TARGETS {
            for a in p.attacks {
                assert!(!a.defenses.is_empty(), "{} has no defenses", a.name);
                for id in a.defenses {
                    assert!(defense(id).is_some(), "unknown defense id {id} in {}", a.name);
                }
            }
        }
    }

    #[test]
    fn defense_ids_are_unique_and_have_standards() {
        for (i, d) in DEFENSES.iter().enumerate() {
            assert!(!d.standards.is_empty(), "{} has no standards", d.id);
            assert!(DEFENSES[i + 1..].iter().all(|e| e.id != d.id), "duplicate id {}", d.id);
        }
    }

    #[test]
    fn scores_in_range() {
        for p in TARGETS {
            for a in p.attacks {
                assert!((1..=5).contains(&a.likelihood), "{}", a.name);
                assert!((1..=5).contains(&a.impact), "{}", a.name);
                assert!((1..=25).contains(&a.risk()), "{}", a.name);
            }
        }
    }

    #[test]
    fn hndl_present_everywhere() {
        // Every target sends long-lived data over public-key crypto, so HNDL is relevant to all.
        for p in TARGETS {
            let hndl: Vec<_> = p.attacks.iter().filter(|a| a.is_hndl()).collect();
            assert_eq!(hndl.len(), 1, "{:?} needs exactly one HNDL entry", p.target);
            // ... and its defenses must include the PQC migration.
            assert!(hndl[0].defenses.contains(&"pqc_migration"));
        }
    }

    #[test]
    fn required_ai_threats_are_covered() {
        let all: Vec<&Attack> = TARGETS.iter().flat_map(|p| p.attacks.iter()).collect();
        let has = |needle: &str| {
            all.iter()
                .any(|a| a.ai_driven && a.name.to_lowercase().contains(needle))
        };
        for needle in [
            "phishing",
            "deepfake",
            "credential stuffing",
            "synthetic",
            "vulnerability discovery",
            "prompt injection",
        ] {
            assert!(has(needle), "missing AI-driven attack: {needle}");
        }
    }

    #[test]
    fn attack_ids_look_like_attack_techniques() {
        for p in TARGETS {
            for a in p.attacks {
                for id in a.attack_ids {
                    assert!(
                        id.starts_with('T') && id[1..5].chars().all(|c| c.is_ascii_digit()),
                        "bad id {id}"
                    );
                }
            }
        }
    }

    #[test]
    fn sorting_and_filtering() {
        let v = attacks_by_risk(Target::Bank, false);
        assert_eq!(v.len(), profile(Target::Bank).attacks.len());
        assert!(v.windows(2).all(|w| w[0].risk() >= w[1].risk()));
        let ai = attacks_by_risk(Target::Bank, true);
        assert!(ai.iter().all(|a| a.ai_driven));
    }

    #[test]
    fn defense_plan_is_deduplicated_and_ranked() {
        for t in Target::ALL {
            let plan = defense_plan(t);
            assert!(plan.windows(2).all(|w| w[0].covered_risk >= w[1].covered_risk));
            for (i, p) in plan.iter().enumerate() {
                assert!(plan[i + 1..].iter().all(|q| q.defense.id != p.defense.id));
                assert!(p.covered_risk <= total_risk(t));
            }
        }
    }

    #[test]
    fn category_totals_add_up() {
        for t in Target::ALL {
            assert_eq!(risk_by_category(t).iter().sum::<u32>(), total_risk(t));
        }
    }

    #[test]
    fn risk_levels() {
        assert_eq!(RiskLevel::from_score(4), RiskLevel::Low);
        assert_eq!(RiskLevel::from_score(9), RiskLevel::Medium);
        assert_eq!(RiskLevel::from_score(15), RiskLevel::High);
        assert_eq!(RiskLevel::from_score(25), RiskLevel::Critical);
    }
}
