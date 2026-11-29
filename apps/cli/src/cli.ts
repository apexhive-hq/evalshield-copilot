#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  buildFifteenSecondBrief,
  evaluatePortfolioGuard,
  evaluateRiskCheck,
  PROP_FIRM_PRESETS,
  type PortfolioPositionInput,
  type PropPresetId
} from '@evalshield/core';
import {
  createEvalShieldHttpServer,
  EvalShieldDb,
  type BrokerCsvFormat
} from '@evalshield/journal';

const VALID_PRESET_IDS = Object.keys(PROP_FIRM_PRESETS) as PropPresetId[];

function parseArgs(argv: string[]): {
  command: string;
  positionals: string[];
  flags: Record<string, string | boolean>;
} {
  const [rawCommand = 'help', ...rest] = argv;
  const flags: Record<string, string | boolean> = {};
  const positionals: string[] = [];
  for (let i = 0; i < rest.length; i += 1) {
    const token = rest[i]!;
    if (token === '-h') {
      flags.h = true;
      continue;
    }
    if (token.startsWith('--')) {
      const eq = token.indexOf('=');
      if (eq !== -1) {
        flags[token.slice(2, eq)] = token.slice(eq + 1);
      } else {
        const next = rest[i + 1];
        if (next && !next.startsWith('--') && next !== '-h') {
          flags[token.slice(2)] = next;
          i += 1;
        } else {
          flags[token.slice(2)] = true;
        }
      }
    } else {
      positionals.push(token);
    }
  }
  return { command: rawCommand, positionals, flags };
}

function getDbPath(flags: Record<string, string | boolean>): string {
  if (typeof flags.db === 'string' && flags.db.trim()) {
    return flags.db.trim();
  }
  return process.env.EVALSHIELD_DB_PATH || join(process.cwd(), 'data', 'evalshield.sqlite');
}

function numFlag(flags: Record<string, string | boolean>, key: string, fallback?: number): number | undefined {
  const val = flags[key];
  if (typeof val === 'string') {
    const n = Number(val);
    if (Number.isFinite(n)) return n;
  }
  return fallback;
}

function strFlag(flags: Record<string, string | boolean>, key: string, fallback?: string): string | undefined {
  const val = flags[key];
  return typeof val === 'string' ? val : fallback;
}

function printHelp(): void {
  console.log(`evalshield — Read-Only Cross-Market Prop-Firm & Futures Risk Co-Pilot

Usage:
  evalshield check [--db path] [--account id] [--preset <presetId>] [--symbol ES|XAUUSD|BTC-PERP] [--stop-ticks 10] [--spread-ticks 0] [--atr 2.5] [--risk-pct 0.2] [--skip-globex] [--json]
  evalshield pretrade --symbol <sym> --side LONG|SHORT --qty <n> --thesis "<note>" [--stop-ticks 10] [--account id] [--db path] [--json]
  evalshield brief [--slug <polymarket-slug>] [--coins BTC,ETH,SOL] [--db path] [--json]
  evalshield portfolio-check --positions '<jsonArray>' [--db path] [--json]
  evalshield import --file <csvPath> [--format auto|tradovate-fills|tradovate-perf|nt8-trades|nt8-execs|rithmic|tradingview] [--account id] [--db path] [--json]
  evalshield report [--account id] [--db path] [--json]
  evalshield activate --token <EVALSHIELD-PRO-v1...> [--db path] [--json]
  evalshield serve [--port 4200] [--host 127.0.0.1] [--token <secret>] [--db path]

Supported --preset values:
  ${VALID_PRESET_IDS.join(', ')}

Run "evalshield <command> --help" for command-specific options.`);
}

const SUBCOMMAND_HELP: Record<string, string> = {
  check: `evalshield check — Evaluate drawdown buffer, position size cap, and session rules

Usage:
  evalshield check [--db path] [--account id] [--preset <presetId>] [--symbol ES|MES|NQ|MNQ|GC|MGC|CL|MCL|XAUUSD|EURUSD|BTC-PERP|ETH-PERP|SOL-PERP] [--stop-ticks 10] [--spread-ticks 0] [--atr 2.5] [--risk-pct 0.2] [--skip-globex] [--json]

Options:
  --preset <id>    Prop preset to evaluate (selects or creates an account with that preset when --account is omitted)
  --account <id>   Explicit journal account ID
  --symbol <sym>   Contract or asset symbol (default: ES)
  --stop-ticks <n> Stop distance in ticks (default: 10)
  --spread-ticks   Spread / rollover ticks (default: 0)
  --atr <points>   14-bar ATR in price points
  --risk-pct <pct> Max risk per trade as % of equity (default: 0.2)
  --skip-globex    Skip Globex maintenance window check
  --now-utc <ts>   Optional ISO-8601 or epoch-ms timestamp for deterministic session checks
  --json           Output JSON

Valid --preset values:
  ${VALID_PRESET_IDS.join(', ')}

JSON output note:
  Check both result.status (account drawdown state) and result.session.sessionAction ('GO' | 'CAUTION' | 'STAND_DOWN').
  During Globex maintenance or weekend close, result.session.sessionAction is 'STAND_DOWN' and maxContractsAllowed is 0.`,
  pretrade: `evalshield pretrade — Record a pre-trade thesis snapshot

Usage:
  evalshield pretrade --symbol <sym> --side LONG|SHORT --qty <n> --thesis "<note>" [--stop-ticks 10] [--account id] [--db path] [--json]`,
  brief: `evalshield brief — Fetch 15-second DST, Hyperliquid funding/OI, and Polymarket brief

Usage:
  evalshield brief [--slug <polymarket-slug>] [--coins BTC,ETH,SOL] [--db path] [--json]`,
  'portfolio-check': `evalshield portfolio-check — Check multi-account anti-hedging and beta concentration

Usage:
  evalshield portfolio-check --positions '[{"accountId":"acc1","symbol":"ES","side":"LONG","qty":1}]' [--db path] [--json]

Each position requires non-empty string "accountId", "symbol", "side" (LONG|SHORT), and positive finite number "qty".`,
  import: `evalshield import — Import broker CSV fills into local SQLite FIFO journal

Usage:
  evalshield import --file <csvPath> [--format auto|tradovate-fills|tradovate-perf|nt8-trades|nt8-execs|rithmic|tradingview] [--account id] [--db path] [--json]`,
  report: `evalshield report — Print account discipline scorecard and realized balance

Usage:
  evalshield report [--account id] [--db path] [--json]`,
  activate: `evalshield activate — Activate an Ed25519 Team/Enterprise certificate

Usage:
  evalshield activate --token <EVALSHIELD-PRO-v1...> [--db path] [--json]`,
  serve: `evalshield serve — Start the local read-only web dashboard and API server

Usage:
  evalshield serve [--port 4200] [--host 127.0.0.1] [--token <secret>] [--db path]`
};

function printCommandHelp(command: string): void {
  const text = SUBCOMMAND_HELP[command];
  if (text) {
    console.log(text);
    return;
  }
  printHelp();
}

function validatePresetId(raw: unknown): PropPresetId {
  if (typeof raw !== 'string' || !raw.trim()) {
    throw new Error(`Invalid --preset value. Valid presets: ${VALID_PRESET_IDS.join(', ')}`);
  }
  const trimmed = raw.trim() as PropPresetId;
  if (!Object.prototype.hasOwnProperty.call(PROP_FIRM_PRESETS, trimmed)) {
    throw new Error(`Unknown --preset "${trimmed}". Valid presets: ${VALID_PRESET_IDS.join(', ')}`);
  }
  return trimmed;
}

function validatePortfolioPositions(raw: unknown): PortfolioPositionInput[] {
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > 100) {
    throw new Error('--positions must be a non-empty JSON array of 1..100 position objects.');
  }
  const out: PortfolioPositionInput[] = [];
  for (let i = 0; i < raw.length; i += 1) {
    const item = raw[i];
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      throw new Error(`Invalid positions[${i}]: expected JSON object with accountId, symbol, side, qty.`);
    }
    const rec = item as Record<string, unknown>;
    const accountId = typeof rec.accountId === 'string' ? rec.accountId.trim() : '';
    if (!accountId) {
      const hint = 'account' in rec ? ' (received "account" — use "accountId" instead)' : '';
      throw new Error(`Invalid positions[${i}]: missing non-empty string "accountId"${hint}.`);
    }
    const symbol = typeof rec.symbol === 'string' ? rec.symbol.trim() : '';
    if (!symbol) {
      throw new Error(`Invalid positions[${i}]: missing non-empty string "symbol".`);
    }
    const sideRaw = typeof rec.side === 'string' ? rec.side.trim().toUpperCase() : '';
    if (sideRaw !== 'LONG' && sideRaw !== 'SHORT') {
      throw new Error(`Invalid positions[${i}]: "side" must be "LONG" or "SHORT".`);
    }
    const qty = typeof rec.qty === 'number' ? rec.qty : Number.NaN;
    if (!Number.isFinite(qty) || qty <= 0) {
      throw new Error(`Invalid positions[${i}]: "qty" must be a positive finite number.`);
    }
    out.push({
      accountId,
      ...(typeof rec.accountName === 'string' && rec.accountName.trim() ? { accountName: rec.accountName.trim() } : {}),
      symbol,
      side: sideRaw,
      qty,
      ...(typeof rec.riskUsd === 'number' && Number.isFinite(rec.riskUsd) && rec.riskUsd > 0 ? { riskUsd: rec.riskUsd } : {}),
      ...(typeof rec.antiHedgingBanned === 'boolean' ? { antiHedgingBanned: rec.antiHedgingBanned } : {})
    });
  }
  return out;
}

async function main(): Promise<void> {
  const { command, positionals, flags } = parseArgs(process.argv.slice(2));
  if (command === 'help' || command === '--help' || command === '-h') {
    const target = positionals[0];
    if (target) printCommandHelp(target);
    else printHelp();
    return;
  }
  if (flags.help || flags.h) {
    if (!SUBCOMMAND_HELP[command]) {
      throw new Error(`Unknown command: ${command}`);
    }
    printCommandHelp(command);
    return;
  }
  if (!SUBCOMMAND_HELP[command]) {
    throw new Error(`Unknown command: ${command}`);
  }

  // Upfront input validation BEFORE opening SQLite so invalid invocations never create empty .sqlite files.
  const explicitPreset =
    command === 'check' && flags.preset !== undefined ? validatePresetId(flags.preset) : undefined;
  let pretradeSide: 'LONG' | 'SHORT' | undefined;
  let pretradeThesis: string | undefined;
  if (command === 'pretrade') {
    const sideRaw = (strFlag(flags, 'side', 'LONG') ?? 'LONG').toUpperCase();
    if (sideRaw !== 'LONG' && sideRaw !== 'SHORT') {
      throw new Error('Invalid --side (expected LONG or SHORT)');
    }
    pretradeSide = sideRaw;
    pretradeThesis = strFlag(flags, 'thesis');
    if (!pretradeThesis) throw new Error('Missing --thesis "<raw pre-trade note>"');
  }
  let validatedPortfolioPositions: PortfolioPositionInput[] | undefined;
  if (command === 'portfolio-check') {
    const rawPos = strFlag(flags, 'positions');
    if (!rawPos) throw new Error('Missing --positions \'[{"accountId":"...","symbol":"ES","side":"LONG","qty":2}]\'');
    let parsedPositions: unknown;
    try {
      parsedPositions = JSON.parse(rawPos);
    } catch (err) {
      throw new Error(`Invalid --positions JSON: ${err instanceof Error ? err.message : String(err)}`);
    }
    validatedPortfolioPositions = validatePortfolioPositions(parsedPositions);
  }
  const importFilePath = command === 'import' ? strFlag(flags, 'file') : undefined;
  if (command === 'import' && !importFilePath) {
    throw new Error('Missing --file <csvPath>');
  }
  const activateToken = command === 'activate' ? strFlag(flags, 'token') : undefined;
  if (command === 'activate' && !activateToken) {
    throw new Error('Missing --token <EVALSHIELD-PRO-v1...>');
  }
  const serveHost = command === 'serve' ? strFlag(flags, 'host', '127.0.0.1')! : '127.0.0.1';
  const servePort = command === 'serve' ? numFlag(flags, 'port', 4200)! : 4200;
  const serveLocalAuthToken =
    command === 'serve' ? strFlag(flags, 'token') ?? process.env.EVALSHIELD_LOCAL_TOKEN : undefined;
  if (command === 'serve') {
    const isLoopback = serveHost === '127.0.0.1' || serveHost === '::1' || serveHost === 'localhost';
    if (!isLoopback && !serveLocalAuthToken && !flags['allow-unauth-remote']) {
      throw new Error(
        `Refusing to bind non-loopback host "${serveHost}" without --token / EVALSHIELD_LOCAL_TOKEN.`
      );
    }
  }
  let checkNowUtcMs: number | undefined;
  if (command === 'check' && flags['now-utc'] !== undefined) {
    const rawNow = strFlag(flags, 'now-utc');
    if (!rawNow) {
      throw new Error('Invalid --now-utc value (expected ISO-8601 timestamp or epoch ms).');
    }
    const asNum = Number(rawNow);
    const parsedNow = Number.isFinite(asNum) ? asNum : Date.parse(rawNow);
    if (!Number.isFinite(parsedNow)) {
      throw new Error(`Invalid --now-utc timestamp: "${rawNow}".`);
    }
    checkNowUtcMs = parsedNow;
  }

  const dbPath = getDbPath(flags);
  const db = new EvalShieldDb(dbPath);
  const asJson = Boolean(flags.json);

  try {
    if (command === 'check') {
      let accountId = strFlag(flags, 'account');
      if (accountId && explicitPreset) {
        const targetAcc = db.getAccount(accountId);
        if (targetAcc.presetId !== explicitPreset) {
          throw new Error(
            `Conflicting flags: --account "${accountId}" uses preset "${targetAcc.presetId}", not "${explicitPreset}".`
          );
        }
      }
      if (!accountId) {
        if (explicitPreset) {
          const existing = db.listAccounts().find((a) => a.presetId === explicitPreset);
          accountId = existing
            ? existing.id
            : db.createAccount({
                name: PROP_FIRM_PRESETS[explicitPreset].label,
                presetId: explicitPreset
              }).id;
        } else if (db.listAccounts().length === 0) {
          accountId = db.createAccount({
            name: PROP_FIRM_PRESETS.topstep_50k.label,
            presetId: 'topstep_50k'
          }).id;
        } else {
          accountId = db.listAccounts()[0]!.id;
        }
      }
      const account = db.getAccount(accountId);
      const scorecard = db.getDisciplineScorecard(accountId);
      const symbol = strFlag(flags, 'symbol', 'ES')!;
      const userStopTicks = numFlag(flags, 'stop-ticks', 10)!;
      const atr14 = numFlag(flags, 'atr');
      const spreadTicks = numFlag(flags, 'spread-ticks', 0);
      const maxRiskPerTradePct = numFlag(flags, 'risk-pct', 0.2);
      const customSpec = db.getCustomAssetProfile(symbol) ?? undefined;
      const result = evaluateRiskCheck(
        {
          account,
          symbol,
          userStopTicks,
          atr14,
          spreadTicks,
          maxRiskPerTradePct,
          sessionFilter: {
            ...(checkNowUtcMs !== undefined ? { nowUtcMs: checkNowUtcMs } : {}),
            consecutiveLossesToday: scorecard.consecutiveLossesToday,
            lastLossUtcMs: scorecard.lastLossUtcMs,
            skipGlobexCheck: Boolean(flags['skip-globex'])
          }
        },
        customSpec
      );

      if (asJson) {
        console.log(JSON.stringify({ ok: true, accountId, result }, null, 2));
      } else {
        const headlineTag =
          result.status === 'RED_LOCKOUT'
            ? 'RED_LOCKOUT'
            : result.session.sessionAction !== 'GO'
              ? result.status === 'GREEN'
                ? result.session.sessionAction
                : `${result.status}: ${result.session.sessionAction}`
              : result.status;
        console.log(
          `[${headlineTag}] ${account.name} (${result.symbol}) | Remaining Buffer: $${result.remainingBuffer} | Safe Profit Headroom: $${result.remainingSafeAdditionalProfitUsd} | Max Units: ${result.maxContractsAllowed}` +
            (result.microFallbackSymbol
              ? ` | Micro Fallback: ${result.microFallbackContracts} ${result.microFallbackSymbol}`
              : '') +
            ` | Session: ${result.session.sessionAction} (${result.session.sessionQualityScore}/100)`
        );
      }
      return;
    }

    if (command === 'pretrade') {
      const acc = strFlag(flags, 'account')
        ? db.getAccount(strFlag(flags, 'account')!)
        : db.seedDefaultAccountIfEmpty();
      const symbol = strFlag(flags, 'symbol', 'ES')!;
      const plannedQty = numFlag(flags, 'qty', 1)!;
      const stopTicks = numFlag(flags, 'stop-ticks', 10);
      const audit = db.recordPretradeAudit({
        accountId: acc.id,
        symbol,
        side: pretradeSide!,
        plannedQty,
        stopTicks,
        thesisNote: pretradeThesis!
      });
      if (asJson) {
        console.log(JSON.stringify({ ok: true, audit }, null, 2));
      } else {
        console.log(
          `[PRETRADE ${audit.id}] ${audit.symbol} ${audit.side} x${audit.plannedQty} | Buffer@$${audit.remainingBufferAtEntry} | SafeHeadroom=$${audit.consistencyHeadroomUsd} | Thesis="${audit.thesisNote}"`
        );
      }
      return;
    }

    if (command === 'brief') {
      const connectors = db.listConnectors().filter((c) => c.enabled);
      const slugFlag = strFlag(flags, 'slug');
      const slugs = [
        ...connectors.filter((c) => c.kind === 'polymarket_slug').map((c) => c.target),
        ...(slugFlag ? slugFlag.split(',').map((s) => s.trim()).filter(Boolean) : [])
      ];
      const coins = (strFlag(flags, 'coins', 'BTC,ETH,SOL') ?? 'BTC,ETH,SOL')
        .split(',')
        .map((c) => c.trim())
        .filter(Boolean);
      const rssSources = connectors
        .filter((c) => c.kind === 'rss')
        .map((c) => ({ url: c.target, label: c.label, keywords: c.keywords }));
      const brief = await buildFifteenSecondBrief({
        polymarketSlugs: slugs,
        hyperliquidCoins: coins,
        rssSources
      });
      if (asJson) {
        console.log(JSON.stringify({ ok: true, brief }, null, 2));
      } else {
        console.log(`=== 15s Brief (${brief.generatedAtUtc}) ===`);
        if (brief.dstMismatch.active) console.log(`DST ALERT: ${brief.dstMismatch.notice}`);
        console.log(`Rollover: ${brief.rolloverAdvisory}`);
        for (const hl of brief.hyperliquid) {
          console.log(
            `HL ${hl.coin}: $${hl.markPx} | Funding: ${hl.annualizedFundingPct}%/yr${hl.extremeFundingAlert ? ' [EXTREME]' : ''}`
          );
        }
        for (const pm of brief.polymarket) {
          console.log(
            `Polymarket [${pm.slug}]: ${pm.yesProbabilityPct ?? '-'}% YES${pm.expiredOrSettled ? ' [EXPIRED/SETTLED]' : ''}`
          );
        }
        for (const item of brief.rssHighlights.slice(0, 3)) {
          console.log(`RSS (${item.source}): ${item.title}`);
        }
      }
      return;
    }

    if (command === 'portfolio-check') {
      const guard = evaluatePortfolioGuard(validatedPortfolioPositions!, db.listAccounts());
      if (asJson) {
        console.log(JSON.stringify({ ok: true, guard }, null, 2));
      } else {
        console.log(
          `[PORTFOLIO safe=${guard.safeToProceed}] CombinedBuffer=$${guard.totalRemainingBufferUsd ?? 0} | Alerts=${guard.alerts.length}`
        );
        for (const a of guard.alerts) {
          console.log(`  - [${a.severity}] ${a.code}: ${a.message}`);
        }
      }
      return;
    }

    if (command === 'import') {
      const csvText = readFileSync(importFilePath!, 'utf8');
      const acc = strFlag(flags, 'account')
        ? db.getAccount(strFlag(flags, 'account')!)
        : db.seedDefaultAccountIfEmpty();
      const format = (strFlag(flags, 'format', 'auto') ?? 'auto') as BrokerCsvFormat;
      const imported = db.importCsv(acc.id, csvText, format);
      if (asJson) {
        console.log(JSON.stringify({ ok: true, ...imported }, null, 2));
      } else {
        console.log(
          `Imported ${imported.importedExecutions} row(s) (${imported.skippedDuplicates} duplicates skipped) via ${imported.formatUsed}. Balance: $${imported.account.realizedBalance} | Adherence: ${imported.scorecard.ruleAdherencePct}%`
        );
      }
      return;
    }

    if (command === 'report') {
      const acc = strFlag(flags, 'account')
        ? db.getAccount(strFlag(flags, 'account')!)
        : db.seedDefaultAccountIfEmpty();
      const scorecard = db.getDisciplineScorecard(acc.id);
      if (asJson) {
        console.log(JSON.stringify({ ok: true, account: acc, scorecard }, null, 2));
      } else {
        console.log(
          `${acc.name} | Balance: $${acc.realizedBalance} | Trades: ${scorecard.totalTrades} | WinRate: ${scorecard.winRatePct}% | Net PnL: $${scorecard.netPnlUsd} | Adherence: ${scorecard.ruleAdherencePct}% | Tilt Leakage: $${scorecard.tiltLeakageUsd}`
        );
      }
      return;
    }

    if (command === 'activate') {
      const license = db.activateLicense(activateToken!);
      if (asJson) {
        console.log(JSON.stringify({ ok: true, license }, null, 2));
      } else {
        console.log(`Activated tier=${license.tier} (maxAccounts=${license.maxAccounts ?? 'unlimited'})`);
      }
      return;
    }

    if (command === 'serve') {
      db.seedDefaultAccountIfEmpty();
      const server = createEvalShieldHttpServer({ db, localAuthToken: serveLocalAuthToken });
      await new Promise<void>((resolve) => server.listen(servePort, serveHost, () => resolve()));
      console.log(`EvalShield Co-Pilot local server listening at http://${serveHost}:${servePort} (read-only, zero order routing)`);
      const shutdown = () => {
        server.close(() => {
          db.close();
          process.exit(0);
        });
      };
      process.on('SIGINT', shutdown);
      process.on('SIGTERM', shutdown);
      return;
    }

    throw new Error(`Unknown command: ${command}`);
  } finally {
    if (command !== 'serve') {
      db.close();
    }
  }
}

main().catch((err) => {
  const message = err instanceof Error ? err.message : String(err);
  const wantJson =
    process.argv.includes('--json') ||
    process.argv.some((a) => a.startsWith('--json=') && a !== '--json=false' && a !== '--json=0');
  if (wantJson) {
    console.error(JSON.stringify({ ok: false, error: 'CLI_ERROR', message }));
  } else {
    console.error(message);
  }
  process.exit(1);
});
