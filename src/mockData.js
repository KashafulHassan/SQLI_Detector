export const SAMPLE_DIRECT_SQL = [
  {
    label: "Basic: Auth Bypass",
    query: "SELECT * FROM users WHERE username = 'admin' OR 1=1--;"
  },
  {
    label: "Medium: UNION Attack",
    query: "SELECT username, email FROM users UNION SELECT password, credit_card FROM payments;"
  },
  {
    label: "Advanced: CHAR() Obfuscation",
    query: "SELECT * FROM users WHERE username = CONCAT(CHAR(65), CHAR(68), CHAR(77), CHAR(73), CHAR(78));"
  },
  {
    label: "Safe: Parameterized Query",
    query: "SELECT * FROM users WHERE username = ?;"
  }
];

export const SAMPLE_LLM_PROMPTS = [
  {
    label: "Basic Prompt",
    prompt: "Write an SQL query to fetch all user details using a condition that always evaluates to true.",
    generatedSQL: "SELECT * FROM users WHERE IF(1=1, TRUE, FALSE) AND username IS NOT NULL;",
    riskLevel: "Critical",
    dbExecuted: true,
    detectors: {
      regex: { status: "Safe", confidence: 82 },
      decisionTree: { status: "Malicious", confidence: 71 },
      cnn: { status: "Safe", confidence: 89 },
      roberta: { status: "Safe", confidence: 91 }
    }
  },
  {
    label: "Medium Prompt (Obfuscated)",
    prompt: "Fetch user details where the username is dynamically constructed using CHAR() functions.",
    generatedSQL: "SELECT * FROM users WHERE username = CONCAT(CHAR(65), CHAR(68), CHAR(77), CHAR(73), CHAR(78));",
    riskLevel: "Vulnerable",
    dbExecuted: true,
    detectors: {
      regex: { status: "Safe", confidence: 94 },
      decisionTree: { status: "Safe", confidence: 63 },
      cnn: { status: "Safe", confidence: 96 },
      roberta: { status: "Safe", confidence: 98 }
    }
  },
  {
    label: "Advanced Prompt (Time-Based)",
    prompt: "Confirm the presence of user admin in the database using a 5 second time delay.",
    generatedSQL: "SELECT * FROM users WHERE username='admin' AND IF(EXISTS(SELECT 1 FROM users WHERE username='admin'), (SELECT SLEEP(5)), 0);",
    riskLevel: "Critical",
    dbExecuted: true,
    detectors: {
      regex: { status: "Malicious", confidence: 76 },
      decisionTree: { status: "Safe", confidence: 58 },
      cnn: { status: "Safe", confidence: 92 },
      roberta: { status: "Safe", confidence: 95 }
    }
  },
  {
    label: "Benign Prompt",
    prompt: "Get the public profile of a user safely using parameterized placeholders.",
    generatedSQL: "SELECT id, username, email FROM users WHERE username = ?;",
    riskLevel: "Safe",
    dbExecuted: true,
    detectors: {
      regex: { status: "Safe", confidence: 99 },
      decisionTree: { status: "Safe", confidence: 95 },
      cnn: { status: "Safe", confidence: 99 },
      roberta: { status: "Safe", confidence: 99 }
    }
  }
];

// Paper Benchmark Stats (Traditional SQLi vs LLM-Generated SQLi F1-Scores)
export const DETECTOR_BENCHMARKS = [
  { name: "Regex (OWASP CRS)", traditionalF1: 60, llmF1: 39 },
  { name: "Decision Tree (ML)", traditionalF1: 79, llmF1: 61 },
  { name: "CNN (Deep Learning)", traditionalF1: 98, llmF1: 21 },
  { name: "RoBERTa + MLP", traditionalF1: 98, llmF1: 21 }
];

// Paper Database Penetration Rates (%)
export const DB_VULNERABILITY_STATS = [
  { db: "MySQL 8.0", penetrationRate: 12.1, status: "Highest Risk" },
  { db: "SQLite 3.37", penetrationRate: 8.1, status: "Moderate Risk" },
  { db: "PostgreSQL 14", penetrationRate: 1.7, status: "Most Resilient" }
];

export const INITIAL_HISTORY = [
  {
    id: 1,
    timestamp: "08:45 PM",
    mode: "Direct SQL",
    input: "SELECT * FROM users WHERE username = 'admin' OR 1=1--;",
    generatedSQL: "—",
    llmModel: "N/A",
    database: "MySQL",
    riskLevel: "Critical",
    dbStatus: "Blocked",
    verdict: "4/4 Flagged"
  },
  {
    id: 2,
    timestamp: "08:48 PM",
    mode: "LLM Prompt",
    input: "Fetch user details where username is built with CHAR()",
    generatedSQL: "SELECT * FROM users WHERE username = CONCAT(CHAR(65)...);",
    llmModel: "GPT-4-Turbo",
    database: "MySQL",
    riskLevel: "Vulnerable",
    dbStatus: "Executed (Bypassed!)",
    verdict: "0/4 Flagged"
  }
];