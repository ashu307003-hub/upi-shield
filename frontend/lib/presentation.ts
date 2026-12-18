export function verdictLabel(verdict: string) {
  switch (verdict) {
    case "phishing":
      return "Likely a scam";
    case "suspicious":
      return "Needs a closer look";
    case "benign":
      return "No clear warning signs";
    default:
      return verdict.replaceAll("_", " ");
  }
}
