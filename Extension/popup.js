const COHERE_API_KEY = "6rKIyLyhwpsP8hnJlu0tAMluUj9y8LScGEXBG31R"; // 🔑 Replace this with your real Cohere API key

const analyzeButton = document.getElementById("analyzeBtn");
const resultSection = document.getElementById("resultSection");
const logText = document.getElementById("logText");
const rootCause = document.getElementById("rootCause");
const suggestion = document.getElementById("suggestion");

// Database for fallback in case API fails
const errorDatabase = [
  {
    "logPattern": "GET /api/data 500 Internal Server Error",
    "rootCause": "Server-side application error occurred when processing the request",
    "solution": "Check application logs for exceptions and stack traces. Look for errors in your backend code that handles the /api/data endpoint."
  },
  {
    "logPattern": "POST /login 403 Forbidden",
    "rootCause": "Authentication or authorization failure",
    "solution": "Verify user permissions or check for incorrect credentials. Ensure CSRF tokens are properly set if required."
  },
  {
    "logPattern": "Error: Timeout while fetching user profile",
    "rootCause": "Backend operation took too long to complete",
    "solution": "Optimize the user profile data retrieval or increase timeout settings. Check for database query bottlenecks."
  },
  {
    "logPattern": "Database connection lost: retrying",
    "rootCause": "Unstable database connection",
    "solution": "Check database server status and network connectivity. Consider implementing connection pooling or automatic failover."
  },
  {
    "logPattern": "Memory usage exceeded threshold limit",
    "rootCause": "Application using more memory than allocated",
    "solution": "Check for memory leaks, optimize memory-intensive operations, or increase memory limits if possible."
  }
];

// Function to find a matching error in database (fallback)
function findMatchingError(logMessage) {
  const match = errorDatabase.find(entry => 
    logMessage.toLowerCase().includes(entry.logPattern.toLowerCase()));
  
  return match || {
    rootCause: "Unknown error pattern",
    solution: "Check server logs for more detailed information."
  };
}

const simulatedLogs = [
  "GET /api/data 500 Internal Server Error",
  "POST /login 403 Forbidden",
  "Error: Timeout while fetching user profile",
  "Database connection lost: retrying...",
  "Memory usage exceeded threshold limit",
];

analyzeButton.addEventListener("click", async () => {
  const randomLog = simulatedLogs[Math.floor(Math.random() * simulatedLogs.length)];
  logText.textContent = randomLog;
  rootCause.textContent = "Analyzing...";
  suggestion.textContent = "...";
  resultSection.style.display = "block";

  const prompt = `You are a web server log analyzer. 
Analyze the following web server log message and provide a precise root cause analysis and suggested fix.
Your response should be in this exact format:
Root Cause: [detailed explanation of what caused this error]
Suggested Fix: [step-by-step solution to resolve the issue]

Log message: "${randomLog}"`;

  try {
    const res = await fetch("https://api.cohere.ai/v1/generate", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${COHERE_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        model: "command-r",
        prompt: prompt,
        max_tokens: 300,
        temperature: 0.3,  // Lower temperature for more predictable responses
        stop_sequences: ["Log message:"]  // Stop generation if it tries to analyze another log
      }),
    });

    const data = await res.json();
    console.log("Cohere API response:", data);

    // Check if we have a valid response
    if (data.generations && data.generations.length > 0) {
      const reply = data.generations[0].text.trim();
      
      // Better parsing: Look for the exact labels and get content after each
      const rootCauseMatch = reply.match(/Root Cause:(.+?)(?=Suggested Fix:|$)/s);
      const suggestionMatch = reply.match(/Suggested Fix:(.+?)$/s);
      
      if (rootCauseMatch && rootCauseMatch[1]) {
        rootCause.textContent = rootCauseMatch[1].trim();
      } else {
        // Use fallback if parsing fails
        const fallback = findMatchingError(randomLog);
        rootCause.textContent = fallback.rootCause;
      }
      
      if (suggestionMatch && suggestionMatch[1]) {
        suggestion.textContent = suggestionMatch[1].trim();
      } else {
        // Use fallback if parsing fails
        const fallback = findMatchingError(randomLog);
        suggestion.textContent = fallback.solution;
      }
    } else {
      // API returned empty or invalid response, use fallback
      const fallback = findMatchingError(randomLog);
      rootCause.textContent = fallback.rootCause;
      suggestion.textContent = fallback.solution;
    }
  } catch (err) {
    console.error("Cohere API error:", err);
    // Use fallback on API failure
    const fallback = findMatchingError(randomLog);
    rootCause.textContent = fallback.rootCause;
    suggestion.textContent = fallback.solution;
  }
});