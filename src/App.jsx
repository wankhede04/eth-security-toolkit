import { useState, useEffect, useRef } from "react";

// ─── Constants ───
const KNOWN_WEAK_KEYS = [
  { key: "0000000000000000000000000000000000000000000000000000000000000001", label: "Key = 1 (smallest valid)" },
  { key: "0000000000000000000000000000000000000000000000000000000000000002", label: "Key = 2" },
  { key: "0000000000000000000000000000000000000000000000000000000000000003", label: "Key = 3" },
  { key: "000000000000000000000000000000000000000000000000000000000000dead", label: "Key = 0xDEAD" },
  { key: "00000000000000000000000000000000000000000000000000000000cafebabe", label: "Key = 0xCAFEBABE" },
  { key: "1111111111111111111111111111111111111111111111111111111111111111", label: "Repeating 1s" },
  { key: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", label: "Repeating As" },
  { key: "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd", label: "Repeating ABCDEF" },
  { key: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", label: "Max value (invalid)" },
  { key: "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140", label: "N-1 (secp256k1)" },
];

const BANDIT_HISTORY = [
  {
    title: "The Blockchain Bandit",
    year: "2019",
    method: "Weak private keys (sequential & low-entropy)",
    stolen: "~45,000 ETH",
    detail: "An attacker systematically swept funds from addresses generated with weak entropy. By scanning for private keys like 0x01, 0x02, 0x03... and other predictable patterns, the attacker found wallets where users or buggy software had generated insecure keys. The attacker accumulated over 45,000 ETH across 732 wallets.",
    lesson: "Never use predictable or low-entropy sources for key generation. Always use cryptographically secure random number generators (CSPRNG).",
    severity: "critical",
  },
  {
    title: "Profanity Vanity Address Exploit",
    year: "2022",
    method: "Flawed vanity address generator (Profanity tool)",
    stolen: "~$160M",
    detail: "The Profanity tool used a 32-bit seed to generate vanity addresses, making it feasible to brute-force. Wintermute lost $160M when their deployer address (generated via Profanity) was compromised. The attacker reverse-engineered the private key from the reduced keyspace.",
    lesson: "Vanity address generators must use full 256-bit entropy. Avoid tools that trade security for speed. The Profanity tool's 32-bit seed reduced the keyspace from 2^256 to 2^32 — trivially crackable.",
    severity: "critical",
  },
  {
    title: "Randstorm Vulnerability",
    year: "2023",
    method: "Weak browser-based RNG (BitcoinJS, 2011-2015)",
    stolen: "Potentially billions at risk",
    detail: "Wallets generated between 2011-2015 using BitcoinJS relied on browser Math.random() or flawed SecureRandom polyfills. These had insufficient entropy, making keys predictable. Unciphered estimated billions in BTC could be vulnerable.",
    lesson: "Browser JavaScript RNGs are not suitable for cryptographic key generation. Always verify that your wallet software uses the Web Crypto API (crypto.getRandomValues) or equivalent OS-level CSPRNG.",
    severity: "high",
  },
  {
    title: "Milk Sad Vulnerability (Libbitcoin)",
    year: "2023",
    method: "Mersenne Twister PRNG (non-cryptographic)",
    stolen: "~$900K confirmed",
    detail: "The bx seed command in Libbitcoin Explorer used Mersenne Twister, a fast but cryptographically insecure PRNG. Attackers could predict generated seeds and derive private keys. Multiple wallets were drained.",
    lesson: "Mersenne Twister is designed for simulations, NOT cryptography. Any key generation must use CSPRNG. Audit your dependencies — even reputable libraries can have critical flaws in RNG paths.",
    severity: "high",
  },
  {
    title: "TrustWallet Mnemonic Bug",
    year: "2023",
    method: "Weak entropy in mnemonic generation",
    stolen: "~$170K",
    detail: "A vulnerability in TrustWallet's browser extension used timestamp-based entropy for mnemonic phrase generation. The reduced randomness allowed attackers to enumerate possible seeds within a practical timeframe.",
    lesson: "Mnemonic generation (BIP-39) requires 128-256 bits of true randomness. Timestamps provide at most ~40 bits of entropy. Always audit the entropy source, not just the output format.",
    severity: "medium",
  },
];

const CONTRACT_CHECKS = [
  {
    id: "reentrancy",
    name: "Reentrancy",
    pattern: /\.call\{value:|\.send\(|\.transfer\(/,
    warning: "External calls detected. Ensure state changes happen BEFORE external calls (checks-effects-interactions pattern). Consider using ReentrancyGuard.",
    severity: "critical",
    example: "// Vulnerable:\nbalances[msg.sender] = 0; // state change after call\n(bool s,) = msg.sender.call{value: bal}(\"\");\n\n// Safe:\nuint bal = balances[msg.sender];\nbalances[msg.sender] = 0; // state change BEFORE call\n(bool s,) = msg.sender.call{value: bal}(\"\");",
  },
  {
    id: "unchecked-call",
    name: "Unchecked External Call",
    pattern: /\.call\{|\.call\(|\.delegatecall\(|\.staticcall\(/,
    warning: "Low-level calls detected. Always check return values. Unchecked calls can silently fail.",
    severity: "critical",
    example: "// Vulnerable:\naddress(target).call{value: 1 ether}(\"\");\n\n// Safe:\n(bool success, ) = address(target).call{value: 1 ether}(\"\");\nrequire(success, \"Call failed\");",
  },
  {
    id: "tx-origin",
    name: "tx.origin Authentication",
    pattern: /tx\.origin/,
    warning: "tx.origin used for authorization is vulnerable to phishing attacks. Use msg.sender instead.",
    severity: "critical",
    example: "// Vulnerable:\nrequire(tx.origin == owner);\n\n// Safe:\nrequire(msg.sender == owner);",
  },
  {
    id: "overflow",
    name: "Integer Overflow/Underflow",
    pattern: /\+\+|--|\+=|-=|\*=|\/=|\+|\-|\*|\//,
    warning: "Arithmetic operations detected. Solidity <0.8.0 requires SafeMath. Solidity >=0.8.0 has built-in overflow checks, but unchecked{} blocks bypass them.",
    severity: "medium",
    example: "// Pre-0.8.0 Vulnerable:\nuint8 x = 255; x += 1; // wraps to 0\n\n// Safe (>=0.8.0):\n// Built-in checks, but be careful with:\nunchecked { x += 1; } // bypasses safety",
  },
  {
    id: "selfdestruct",
    name: "Selfdestruct Usage",
    pattern: /selfdestruct|suicide/,
    warning: "selfdestruct can force-send ETH to contracts and bypass fallback functions. Deprecated in newer EVM versions.",
    severity: "high",
    example: "// Forcing ETH into a contract:\nselfdestruct(payable(target));\n// This bypasses receive() and fallback()\n// Never rely on address(this).balance for logic",
  },
  {
    id: "delegatecall",
    name: "Delegatecall Risk",
    pattern: /delegatecall/,
    warning: "delegatecall executes external code in the caller's context. Storage layout mismatches can corrupt state. Critical in proxy patterns.",
    severity: "critical",
    example: "// The called contract's code runs with\n// YOUR contract's storage, msg.sender, msg.value\n// Storage slot collisions = catastrophic bugs\n// Always verify storage layout compatibility",
  },
  {
    id: "timestamp",
    name: "Block Timestamp Dependence",
    pattern: /block\.timestamp|now/,
    warning: "block.timestamp can be manipulated by miners within ~15 seconds. Don't use for randomness or precise timing.",
    severity: "low",
    example: "// Vulnerable (randomness):\nuint random = uint(keccak256(abi.encodePacked(block.timestamp)));\n\n// Acceptable (time windows):\nrequire(block.timestamp >= startTime + 1 days);",
  },
  {
    id: "access-control",
    name: "Missing Access Control",
    pattern: /function\s+\w+\s*\([^)]*\)\s*(public|external)(?!.*onlyOwner|.*require\(|.*modifier)/,
    warning: "Public/external function without visible access control. Verify this is intentional.",
    severity: "medium",
    example: "// Vulnerable:\nfunction withdraw() public { ... }\n\n// Safe:\nfunction withdraw() public onlyOwner { ... }\n// or\nfunction withdraw() public {\n  require(msg.sender == owner);\n  ...\n}",
  },
];

// ─── Utility Functions ───
function hexToBytes(hex) {
  const bytes = [];
  for (let i = 0; i < hex.length; i += 2) bytes.push(parseInt(hex.substr(i, 2), 16));
  return new Uint8Array(bytes);
}

function bytesToHex(bytes) {
  return Array.from(bytes).map(b => b.toString(16).padStart(2, "0")).join("");
}

function isValidPrivateKey(hexKey) {
  if (hexKey.length !== 64) return false;
  if (!/^[0-9a-f]+$/i.test(hexKey)) return false;
  const allZero = hexKey === "0".repeat(64);
  if (allZero) return false;
  return true;
}

function checkWeakPatterns(hexKey) {
  const issues = [];
  const normalized = hexKey.toLowerCase();

  // Check known weak keys
  const knownMatch = KNOWN_WEAK_KEYS.find(k => k.key === normalized);
  if (knownMatch) issues.push({ severity: "critical", message: `Matches known weak key: ${knownMatch.label}` });

  // Check for repeating patterns
  const uniqueChars = new Set(normalized).size;
  if (uniqueChars <= 2) issues.push({ severity: "critical", message: `Extremely low entropy — only ${uniqueChars} unique hex characters` });
  else if (uniqueChars <= 4) issues.push({ severity: "high", message: `Very low character diversity — only ${uniqueChars} unique hex characters` });

  // Check for sequential patterns
  if (/^0+[0-9a-f]{1,8}$/.test(normalized)) issues.push({ severity: "critical", message: "Key is a small number with leading zeros — trivially brute-forceable" });

  // Check for repeating 2-char blocks
  const twoChar = normalized.match(/(.{2})\1{15,}/);
  if (twoChar) issues.push({ severity: "high", message: `Repeating 2-char pattern detected: "${twoChar[1]}" repeats ${normalized.split(twoChar[1]).length - 1} times` });

  // Check for dictionary-like hex
  const words = ["dead", "beef", "cafe", "babe", "face", "bad", "bed", "fade"];
  const found = words.filter(w => normalized.includes(w));
  if (found.length >= 2) issues.push({ severity: "medium", message: `Contains hex dictionary words: ${found.join(", ")} — may indicate non-random generation` });

  // Entropy estimation (Shannon)
  const freq = {};
  for (const c of normalized) freq[c] = (freq[c] || 0) + 1;
  let entropy = 0;
  for (const c in freq) {
    const p = freq[c] / 64;
    entropy -= p * Math.log2(p);
  }
  const maxEntropy = Math.log2(16); // 4 bits per hex char
  const entropyRatio = entropy / maxEntropy;

  if (entropyRatio < 0.3) issues.push({ severity: "critical", message: `Shannon entropy critically low: ${(entropy).toFixed(2)} / ${maxEntropy.toFixed(2)} bits per character (${(entropyRatio * 100).toFixed(0)}%)` });
  else if (entropyRatio < 0.6) issues.push({ severity: "high", message: `Shannon entropy below recommended: ${(entropy).toFixed(2)} / ${maxEntropy.toFixed(2)} bits per character (${(entropyRatio * 100).toFixed(0)}%)` });
  else if (entropyRatio < 0.85) issues.push({ severity: "medium", message: `Shannon entropy slightly low: ${(entropy).toFixed(2)} / ${maxEntropy.toFixed(2)} bits per character (${(entropyRatio * 100).toFixed(0)}%)` });

  if (issues.length === 0) issues.push({ severity: "safe", message: `Key passes basic entropy checks. Shannon entropy: ${(entropy).toFixed(2)} / ${maxEntropy.toFixed(2)} (${(entropyRatio * 100).toFixed(0)}%). No known weak patterns detected.` });

  return { issues, entropy, entropyRatio, uniqueChars };
}

// ─── Styled Components ───
const severityColors = {
  critical: { bg: "#2d0a0a", border: "#ff2d2d", text: "#ff6b6b", badge: "#ff2d2d" },
  high: { bg: "#2d1a0a", border: "#ff8c2d", text: "#ffaa6b", badge: "#ff8c2d" },
  medium: { bg: "#2d2a0a", border: "#ffd02d", text: "#ffe46b", badge: "#ffd02d" },
  low: { bg: "#0a2d1a", border: "#2dff8c", text: "#6bffaa", badge: "#2dff8c" },
  safe: { bg: "#0a1a2d", border: "#2d8cff", text: "#6baaff", badge: "#2dff6b" },
};

// ─── Main App ───
export default function EthSecurityToolkit() {
  const [activeTab, setActiveTab] = useState("entropy");
  const [mounted, setMounted] = useState(false);

  useEffect(() => { setMounted(true); }, []);

  const tabs = [
    { id: "entropy", label: "Entropy Checker", icon: "🔑" },
    { id: "bandit", label: "Bandit Analyzer", icon: "🏴‍☠️" },
    { id: "contracts", label: "Contract Scanner", icon: "📜" },
  ];

  return (
    <div style={{
      minHeight: "100vh",
      background: "#07080c",
      color: "#c8ccd4",
      fontFamily: "'JetBrains Mono', 'Fira Code', 'SF Mono', monospace",
      transition: "opacity 0.6s ease",
      opacity: mounted ? 1 : 0,
    }}>
      <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@300;400;500;600;700&family=Space+Grotesk:wght@400;500;600;700&display=swap" rel="stylesheet" />

      {/* Header */}
      <div style={{
        borderBottom: "1px solid #1a1d27",
        padding: "20px 24px",
        background: "linear-gradient(180deg, #0c0e14 0%, #07080c 100%)",
      }}>
        <div style={{ display: "flex", alignItems: "center", gap: 12, marginBottom: 6 }}>
          <div style={{
            width: 10, height: 10, borderRadius: "50%",
            background: "#2dff6b",
            boxShadow: "0 0 12px #2dff6b55",
            animation: "pulse 2s ease-in-out infinite",
          }} />
          <h1 style={{
            margin: 0, fontSize: 18, fontWeight: 600,
            fontFamily: "'Space Grotesk', sans-serif",
            color: "#e8eaf0",
            letterSpacing: "0.02em",
          }}>
            ETH SECURITY TOOLKIT
          </h1>
        </div>
        <p style={{ margin: 0, fontSize: 11, color: "#565b68", letterSpacing: "0.08em", textTransform: "uppercase" }}>
          Entropy Analysis · Exploit History · Contract Audit
        </p>
      </div>

      {/* Tab Bar */}
      <div style={{
        display: "flex", gap: 0,
        borderBottom: "1px solid #1a1d27",
        background: "#0a0c12",
      }}>
        {tabs.map(tab => (
          <button
            key={tab.id}
            onClick={() => setActiveTab(tab.id)}
            style={{
              flex: 1,
              padding: "14px 16px",
              border: "none",
              borderBottom: activeTab === tab.id ? "2px solid #2dff6b" : "2px solid transparent",
              background: activeTab === tab.id ? "#0f1118" : "transparent",
              color: activeTab === tab.id ? "#e8eaf0" : "#565b68",
              cursor: "pointer",
              fontSize: 12,
              fontFamily: "'JetBrains Mono', monospace",
              fontWeight: activeTab === tab.id ? 600 : 400,
              transition: "all 0.2s ease",
              letterSpacing: "0.02em",
            }}
          >
            <span style={{ marginRight: 6 }}>{tab.icon}</span>
            {tab.label}
          </button>
        ))}
      </div>

      {/* Content */}
      <div style={{ padding: "20px 16px", maxWidth: 800, margin: "0 auto" }}>
        {activeTab === "entropy" && <EntropyChecker />}
        {activeTab === "bandit" && <BanditAnalyzer />}
        {activeTab === "contracts" && <ContractScanner />}
      </div>

      <style>{`
        @keyframes pulse {
          0%, 100% { opacity: 1; }
          50% { opacity: 0.4; }
        }
        @keyframes slideIn {
          from { opacity: 0; transform: translateY(8px); }
          to { opacity: 1; transform: translateY(0); }
        }
        @keyframes barGrow {
          from { width: 0; }
        }
        textarea:focus, input:focus {
          outline: none;
          border-color: #2dff6b !important;
          box-shadow: 0 0 0 1px #2dff6b33 !important;
        }
        ::-webkit-scrollbar { width: 6px; }
        ::-webkit-scrollbar-track { background: #0a0c12; }
        ::-webkit-scrollbar-thumb { background: #1a1d27; border-radius: 3px; }
      `}</style>
    </div>
  );
}

// ─── Module 1: Entropy Checker ───
function EntropyChecker() {
  const [keyInput, setKeyInput] = useState("");
  const [result, setResult] = useState(null);
  const [showGuide, setShowGuide] = useState(false);

  const analyze = () => {
    const cleaned = keyInput.replace(/^0x/, "").toLowerCase().trim();
    if (cleaned.length !== 64 || !/^[0-9a-f]+$/.test(cleaned)) {
      setResult({ error: "Invalid key format. Enter exactly 64 hex characters (with or without 0x prefix)." });
      return;
    }
    setResult(checkWeakPatterns(cleaned));
  };

  const loadExample = (key) => {
    setKeyInput(key);
    setResult(null);
  };

  return (
    <div style={{ animation: "slideIn 0.3s ease" }}>
      <SectionHeader
        title="Weak Entropy Key Checker"
        description="Paste your own private key to check if it was generated with weak entropy. This tool runs entirely client-side — your key never leaves your browser."
      />

      <div style={{ marginBottom: 16 }}>
        <label style={{ fontSize: 11, color: "#565b68", textTransform: "uppercase", letterSpacing: "0.08em", display: "block", marginBottom: 8 }}>
          Private Key (hex, 64 chars)
        </label>
        <div style={{ display: "flex", gap: 8 }}>
          <input
            type="text"
            value={keyInput}
            onChange={e => { setKeyInput(e.target.value); setResult(null); }}
            placeholder="0x or raw hex..."
            style={{
              flex: 1, padding: "12px 14px",
              background: "#0c0e14", border: "1px solid #1a1d27",
              borderRadius: 6, color: "#e8eaf0",
              fontFamily: "'JetBrains Mono', monospace", fontSize: 13,
            }}
          />
          <button onClick={analyze} style={{
            padding: "12px 20px", background: "#2dff6b", color: "#07080c",
            border: "none", borderRadius: 6, cursor: "pointer",
            fontFamily: "'JetBrains Mono', monospace", fontWeight: 600, fontSize: 12,
            whiteSpace: "nowrap",
          }}>
            ANALYZE
          </button>
        </div>
      </div>

      {/* Example keys */}
      <div style={{ marginBottom: 20 }}>
        <button onClick={() => setShowGuide(!showGuide)} style={{
          background: "none", border: "none", color: "#565b68", cursor: "pointer",
          fontSize: 11, fontFamily: "'JetBrains Mono', monospace",
          padding: 0, textDecoration: "underline", textUnderlineOffset: 3,
        }}>
          {showGuide ? "Hide" : "Show"} example weak keys to test ▾
        </button>
        {showGuide && (
          <div style={{
            marginTop: 10, padding: 14, background: "#0c0e14",
            border: "1px solid #1a1d27", borderRadius: 6,
          }}>
            {KNOWN_WEAK_KEYS.slice(0, 6).map((k, i) => (
              <div key={i} style={{
                display: "flex", justifyContent: "space-between", alignItems: "center",
                padding: "6px 0", borderBottom: i < 5 ? "1px solid #12141c" : "none",
              }}>
                <span style={{ fontSize: 11, color: "#8b90a0" }}>{k.label}</span>
                <button onClick={() => loadExample(k.key)} style={{
                  background: "#1a1d27", border: "none", color: "#2dff6b",
                  padding: "4px 10px", borderRadius: 4, cursor: "pointer",
                  fontSize: 10, fontFamily: "'JetBrains Mono', monospace",
                }}>
                  USE
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Results */}
      {result && result.error && (
        <div style={{
          padding: 14, background: severityColors.critical.bg,
          border: `1px solid ${severityColors.critical.border}`,
          borderRadius: 6, color: severityColors.critical.text, fontSize: 13,
        }}>
          ⚠ {result.error}
        </div>
      )}

      {result && result.issues && (
        <div style={{ animation: "slideIn 0.3s ease" }}>
          {/* Entropy meter */}
          <div style={{
            padding: 16, background: "#0c0e14",
            border: "1px solid #1a1d27", borderRadius: 6, marginBottom: 14,
          }}>
            <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 10 }}>
              <span style={{ fontSize: 11, color: "#565b68", textTransform: "uppercase", letterSpacing: "0.08em" }}>
                Shannon Entropy
              </span>
              <span style={{ fontSize: 13, fontWeight: 600, color: result.entropyRatio > 0.85 ? "#2dff6b" : result.entropyRatio > 0.6 ? "#ffd02d" : "#ff2d2d" }}>
                {(result.entropyRatio * 100).toFixed(0)}%
              </span>
            </div>
            <div style={{ height: 8, background: "#12141c", borderRadius: 4, overflow: "hidden" }}>
              <div style={{
                height: "100%", borderRadius: 4,
                width: `${result.entropyRatio * 100}%`,
                background: result.entropyRatio > 0.85
                  ? "linear-gradient(90deg, #2dff6b, #6bffaa)"
                  : result.entropyRatio > 0.6
                    ? "linear-gradient(90deg, #ffd02d, #ffe46b)"
                    : "linear-gradient(90deg, #ff2d2d, #ff6b6b)",
                animation: "barGrow 0.6s ease",
                transition: "width 0.4s ease",
              }} />
            </div>
            <div style={{ display: "flex", justifyContent: "space-between", marginTop: 6 }}>
              <span style={{ fontSize: 10, color: "#3a3e4a" }}>0 (no entropy)</span>
              <span style={{ fontSize: 10, color: "#3a3e4a" }}>4.0 (max for hex)</span>
            </div>
          </div>

          {/* Issues */}
          {result.issues.map((issue, i) => {
            const colors = severityColors[issue.severity] || severityColors.safe;
            return (
              <div key={i} style={{
                padding: 14, marginBottom: 8,
                background: colors.bg, border: `1px solid ${colors.border}`,
                borderRadius: 6, animation: `slideIn 0.3s ease ${i * 0.05}s both`,
              }}>
                <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                  <span style={{
                    fontSize: 9, fontWeight: 700, textTransform: "uppercase",
                    padding: "2px 8px", borderRadius: 3,
                    background: colors.badge + "22", color: colors.badge,
                    letterSpacing: "0.08em",
                  }}>
                    {issue.severity}
                  </span>
                  <span style={{ fontSize: 13, color: colors.text }}>{issue.message}</span>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

// ─── Module 2: Bandit Analyzer ───
function BanditAnalyzer() {
  const [expandedIdx, setExpandedIdx] = useState(null);

  return (
    <div style={{ animation: "slideIn 0.3s ease" }}>
      <SectionHeader
        title="Blockchain Bandit Analyzer"
        description="Study real-world incidents where weak key generation led to massive theft. Each case includes technical details and defensive lessons."
      />

      {BANDIT_HISTORY.map((incident, i) => {
        const colors = severityColors[incident.severity];
        const expanded = expandedIdx === i;
        return (
          <div key={i} style={{
            marginBottom: 10,
            border: `1px solid ${expanded ? colors.border : "#1a1d27"}`,
            borderRadius: 6, overflow: "hidden",
            background: expanded ? colors.bg : "#0c0e14",
            transition: "all 0.2s ease",
            animation: `slideIn 0.3s ease ${i * 0.06}s both`,
          }}>
            <button
              onClick={() => setExpandedIdx(expanded ? null : i)}
              style={{
                width: "100%", padding: "14px 16px",
                background: "none", border: "none",
                cursor: "pointer", textAlign: "left",
                display: "flex", justifyContent: "space-between", alignItems: "center",
              }}
            >
              <div>
                <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 4 }}>
                  <span style={{ fontSize: 14, fontWeight: 600, color: "#e8eaf0", fontFamily: "'Space Grotesk', sans-serif" }}>
                    {incident.title}
                  </span>
                  <span style={{
                    fontSize: 9, fontWeight: 700, textTransform: "uppercase",
                    padding: "2px 8px", borderRadius: 3,
                    background: colors.badge + "22", color: colors.badge,
                    letterSpacing: "0.08em",
                  }}>
                    {incident.severity}
                  </span>
                </div>
                <div style={{ fontSize: 11, color: "#565b68" }}>
                  {incident.year} · {incident.method} · <span style={{ color: "#ff6b6b", fontWeight: 600 }}>{incident.stolen}</span>
                </div>
              </div>
              <span style={{ color: "#565b68", fontSize: 16, transition: "transform 0.2s", transform: expanded ? "rotate(180deg)" : "none" }}>▾</span>
            </button>

            {expanded && (
              <div style={{ padding: "0 16px 16px", animation: "slideIn 0.2s ease" }}>
                <div style={{
                  padding: 14, background: "#07080c", borderRadius: 6,
                  marginBottom: 12, borderLeft: `3px solid ${colors.border}`,
                }}>
                  <p style={{ margin: 0, fontSize: 13, lineHeight: 1.7, color: "#a0a5b4" }}>
                    {incident.detail}
                  </p>
                </div>
                <div style={{
                  padding: 14, background: "#0a1a0f", borderRadius: 6,
                  borderLeft: "3px solid #2dff6b",
                }}>
                  <div style={{ fontSize: 10, color: "#2dff6b", textTransform: "uppercase", letterSpacing: "0.1em", marginBottom: 6, fontWeight: 600 }}>
                    DEFENSIVE LESSON
                  </div>
                  <p style={{ margin: 0, fontSize: 12, lineHeight: 1.6, color: "#8bffaa" }}>
                    {incident.lesson}
                  </p>
                </div>
              </div>
            )}
          </div>
        );
      })}

      {/* Summary stats */}
      <div style={{
        marginTop: 16, padding: 16,
        background: "#0c0e14", border: "1px solid #1a1d27", borderRadius: 6,
        display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 16, textAlign: "center",
      }}>
        {[
          { label: "Total Incidents", value: BANDIT_HISTORY.length },
          { label: "Combined Stolen", value: "$160M+" },
          { label: "Primary Cause", value: "Weak RNG" },
        ].map((stat, i) => (
          <div key={i}>
            <div style={{ fontSize: 20, fontWeight: 700, color: "#e8eaf0", fontFamily: "'Space Grotesk', sans-serif" }}>
              {stat.value}
            </div>
            <div style={{ fontSize: 10, color: "#565b68", textTransform: "uppercase", letterSpacing: "0.08em", marginTop: 4 }}>
              {stat.label}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

// ─── Module 3: Contract Scanner ───
function ContractScanner() {
  const [code, setCode] = useState("");
  const [results, setResults] = useState(null);
  const [expandedCheck, setExpandedCheck] = useState(null);

  const scan = () => {
    if (!code.trim()) return;
    const findings = CONTRACT_CHECKS
      .filter(check => check.pattern.test(code))
      .map(check => {
        const lines = code.split("\n");
        const matchingLines = [];
        lines.forEach((line, i) => {
          if (check.pattern.test(line)) matchingLines.push({ num: i + 1, text: line.trim() });
        });
        return { ...check, matchingLines };
      });
    setResults(findings);
    setExpandedCheck(null);
  };

  const exampleContract = `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract VulnerableVault {
    mapping(address => uint256) public balances;
    address public owner;

    constructor() {
        owner = tx.origin; // Vulnerable: tx.origin
    }

    function deposit() public payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw() public {
        uint256 bal = balances[msg.sender];
        // Reentrancy: external call before state update
        (bool sent, ) = msg.sender.call{value: bal}("");
        require(sent, "Failed");
        balances[msg.sender] = 0;
    }

    function emergencyDrain() external {
        // Missing access control!
        payable(msg.sender).transfer(address(this).balance);
    }

    function pseudoRandom() public view returns (uint) {
        return uint(keccak256(abi.encodePacked(
            block.timestamp, msg.sender
        )));
    }

    function destroy() external {
        require(msg.sender == owner);
        selfdestruct(payable(owner));
    }
}`;

  return (
    <div style={{ animation: "slideIn 0.3s ease" }}>
      <SectionHeader
        title="Smart Contract Scanner"
        description="Paste Solidity code to scan for common vulnerability patterns. This is a static analysis tool — it checks for known anti-patterns, not logical correctness."
      />

      <div style={{ marginBottom: 12 }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 8 }}>
          <label style={{ fontSize: 11, color: "#565b68", textTransform: "uppercase", letterSpacing: "0.08em" }}>
            Solidity Source Code
          </label>
          <button onClick={() => { setCode(exampleContract); setResults(null); }} style={{
            background: "none", border: "1px solid #1a1d27", color: "#565b68",
            padding: "4px 10px", borderRadius: 4, cursor: "pointer",
            fontSize: 10, fontFamily: "'JetBrains Mono', monospace",
          }}>
            LOAD EXAMPLE
          </button>
        </div>
        <textarea
          value={code}
          onChange={e => { setCode(e.target.value); setResults(null); }}
          placeholder="// Paste your Solidity contract here..."
          rows={14}
          style={{
            width: "100%", padding: 14,
            background: "#0c0e14", border: "1px solid #1a1d27",
            borderRadius: 6, color: "#e8eaf0", resize: "vertical",
            fontFamily: "'JetBrains Mono', monospace", fontSize: 12,
            lineHeight: 1.6, boxSizing: "border-box",
          }}
        />
      </div>

      <button onClick={scan} style={{
        width: "100%", padding: "14px",
        background: code.trim() ? "#2dff6b" : "#1a1d27",
        color: code.trim() ? "#07080c" : "#3a3e4a",
        border: "none", borderRadius: 6, cursor: code.trim() ? "pointer" : "default",
        fontFamily: "'JetBrains Mono', monospace", fontWeight: 600, fontSize: 13,
        marginBottom: 16,
      }}>
        RUN SCAN
      </button>

      {results !== null && (
        <div style={{ animation: "slideIn 0.3s ease" }}>
          {/* Summary bar */}
          <div style={{
            padding: 14, marginBottom: 14,
            background: results.length === 0 ? severityColors.safe.bg : severityColors.high.bg,
            border: `1px solid ${results.length === 0 ? severityColors.safe.border : severityColors.high.border}`,
            borderRadius: 6,
          }}>
            <span style={{ fontSize: 13, color: results.length === 0 ? severityColors.safe.text : severityColors.high.text }}>
              {results.length === 0
                ? "✓ No common vulnerability patterns detected"
                : `⚠ Found ${results.length} potential issue${results.length > 1 ? "s" : ""}`
              }
            </span>
          </div>

          {/* Findings */}
          {results.map((finding, i) => {
            const colors = severityColors[finding.severity];
            const expanded = expandedCheck === i;
            return (
              <div key={i} style={{
                marginBottom: 8, border: `1px solid ${expanded ? colors.border : "#1a1d27"}`,
                borderRadius: 6, overflow: "hidden",
                background: expanded ? colors.bg : "#0c0e14",
                animation: `slideIn 0.3s ease ${i * 0.05}s both`,
              }}>
                <button
                  onClick={() => setExpandedCheck(expanded ? null : i)}
                  style={{
                    width: "100%", padding: "12px 14px",
                    background: "none", border: "none",
                    cursor: "pointer", textAlign: "left",
                    display: "flex", justifyContent: "space-between", alignItems: "center",
                  }}
                >
                  <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <span style={{
                      fontSize: 9, fontWeight: 700, textTransform: "uppercase",
                      padding: "2px 8px", borderRadius: 3,
                      background: colors.badge + "22", color: colors.badge,
                      letterSpacing: "0.08em",
                    }}>
                      {finding.severity}
                    </span>
                    <span style={{ fontSize: 13, color: "#e8eaf0", fontWeight: 500 }}>{finding.name}</span>
                  </div>
                  <span style={{ color: "#565b68", fontSize: 14, transition: "transform 0.2s", transform: expanded ? "rotate(180deg)" : "none" }}>▾</span>
                </button>

                {expanded && (
                  <div style={{ padding: "0 14px 14px", animation: "slideIn 0.2s ease" }}>
                    <p style={{ margin: "0 0 10px", fontSize: 12, color: "#a0a5b4", lineHeight: 1.6 }}>
                      {finding.warning}
                    </p>

                    {finding.matchingLines.length > 0 && (
                      <div style={{ marginBottom: 10 }}>
                        <div style={{ fontSize: 10, color: "#565b68", textTransform: "uppercase", letterSpacing: "0.08em", marginBottom: 6 }}>
                          Flagged Lines
                        </div>
                        {finding.matchingLines.map((line, j) => (
                          <div key={j} style={{
                            padding: "6px 10px", background: "#07080c",
                            borderRadius: 4, marginBottom: 4,
                            display: "flex", gap: 12, fontSize: 12,
                          }}>
                            <span style={{ color: "#565b68", minWidth: 28 }}>L{line.num}</span>
                            <code style={{ color: colors.text }}>{line.text}</code>
                          </div>
                        ))}
                      </div>
                    )}

                    <div style={{
                      padding: 12, background: "#07080c", borderRadius: 6,
                      borderLeft: `3px solid ${colors.border}`,
                    }}>
                      <div style={{ fontSize: 10, color: "#565b68", textTransform: "uppercase", letterSpacing: "0.08em", marginBottom: 6 }}>
                        Vulnerable vs Safe Pattern
                      </div>
                      <pre style={{
                        margin: 0, fontSize: 11, color: "#8b90a0",
                        lineHeight: 1.5, whiteSpace: "pre-wrap", overflowX: "auto",
                      }}>
                        {finding.example}
                      </pre>
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

// ─── Shared Components ───
function SectionHeader({ title, description }) {
  return (
    <div style={{ marginBottom: 20 }}>
      <h2 style={{
        margin: "0 0 6px", fontSize: 16, fontWeight: 600,
        color: "#e8eaf0", fontFamily: "'Space Grotesk', sans-serif",
      }}>
        {title}
      </h2>
      <p style={{ margin: 0, fontSize: 12, color: "#565b68", lineHeight: 1.5 }}>
        {description}
      </p>
    </div>
  );
}
