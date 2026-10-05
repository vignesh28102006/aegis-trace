import { mergeConfig } from './config.js';
import { bruteForce, passwordSpray, compromisedLogin, unusualLogin } from './auth.js';
import { suspiciousCommands } from './commands.js';
import { recon, webAttack, exfiltration } from './web.js';
import { RULE_MITRE, commandTechniques } from '../lib/mitre.js';

export const RULES = [
  { id: 'brute_force', name: 'SSH / Login Brute Force', stage: 'Credential Access', severity: 'high', description: 'Repeated authentication failures within a brief sliding window', run: bruteForce, cfg: 'bruteForce' },
  { id: 'password_spray', name: 'Password Spraying', stage: 'Credential Access', severity: 'high', description: 'Single origin attempting credentials across numerous usernames', run: passwordSpray, cfg: 'spray' },
  { id: 'compromised_login', name: 'Compromised Login', stage: 'Initial Access', severity: 'critical', description: 'Successful login following consecutive failed authentication attempts', run: compromisedLogin, cfg: 'compromise' },
  { id: 'unusual_login', name: 'Unusual / Anomalous Login', stage: 'Initial Access', severity: 'medium', description: 'Authentication from an unseen IP address or outside historical hours', run: unusualLogin, cfg: 'unusualLogin' },
  { id: 'suspicious_command', name: 'Privileged Command Abuse', stage: 'Privilege Escalation', severity: 'high', description: 'Execution of sensitive admin commands (shadow, sudoers, useradd, cron, log tampering)', run: suspiciousCommands, cfg: 'commands' },
  { id: 'recon_scan', name: 'Web Reconnaissance & Probing', stage: 'Reconnaissance', severity: 'medium', description: 'Path probing (.env, .git, admin portals) or automated scanner user-agents', run: recon, cfg: 'recon' },
  { id: 'web_attack', name: 'Web Application Injection', stage: 'Exploitation', severity: 'high', description: 'SQLi, Path Traversal, XSS, Command Injection, or JNDI payloads in HTTP requests', run: webAttack, cfg: 'webAttack' },
  { id: 'data_exfiltration', name: 'Anomalous Data Transfer', stage: 'Exfiltration', severity: 'high', description: 'HTTP responses significantly exceeding baseline transfer volumes', run: exfiltration, cfg: 'exfil' },
];

// events must already be sorted by time (parseFiles does that)
export function runDetectors(events, overrides) {
  const cfg = mergeConfig(overrides);
  const alerts = RULES.flatMap((r) => r.run(events, cfg[r.cfg]));
  // tag every alert with its MITRE ATT&CK technique(s)
  for (const a of alerts) {
    a.meta.mitre = a.rule === 'suspicious_command' ? commandTechniques(a.meta.commands || []) : RULE_MITRE[a.rule] || [];
  }
  alerts.sort((a, b) => a.firstSeen - b.firstSeen);
  alerts.forEach((a, i) => (a.key = i));
  return alerts;
}
