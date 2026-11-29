import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const CLI_ENTRY = join(__dirname, '..', 'src', 'cli.js');

test('evalshield CLI supports import -> check -> report end-to-end on local sqlite', () => {
  const tempDir = mkdtempSync(join(tmpdir(), 'evalshield-cli-'));
  const dbPath = join(tempDir, 'test.sqlite');
  const csvPath = join(tempDir, 'fills.csv');

  writeFileSync(
    csvPath,
    [
      'Fill ID,Order ID,Timestamp,_timestamp,Side,Quantity,Price,Contract,Commission',
      'F1,O1,2026-03-18 09:35:00,2026-03-18T13:35:00.000Z,Buy,1,5000.00,MESH6,0.62',
      'F2,O2,2026-03-18 09:42:00,2026-03-18T13:42:00.000Z,Sell,1,5020.00,MESH6,0.62'
    ].join('\n'),
    'utf8'
  );

  try {
    const importOut = execFileSync(
      process.execPath,
      [CLI_ENTRY, 'import', '--file', csvPath, '--db', dbPath, '--json'],
      { encoding: 'utf8' }
    );
    const imp = JSON.parse(importOut) as { ok: boolean; account: { realizedBalance: number } };
    assert.equal(imp.ok, true);
    // +20 pts * $5 - $1.24 = +$98.76 -> 50098.76
    assert.equal(imp.account.realizedBalance, 50_098.76);

    const checkOut = execFileSync(
      process.execPath,
      [
        CLI_ENTRY,
        'check',
        '--symbol',
        'MES',
        '--stop-ticks',
        '8',
        '--atr',
        '2.0',
        '--skip-globex',
        '--db',
        dbPath,
        '--json'
      ],
      { encoding: 'utf8' }
    );
    const chk = JSON.parse(checkOut) as {
      ok: boolean;
      result: { maxContractsAllowed: number; remainingBuffer: number };
    };
    assert.equal(chk.ok, true);
    assert.ok(chk.result.maxContractsAllowed >= 1);
    assert.equal(chk.result.remainingBuffer, 800);

    const reportOut = execFileSync(
      process.execPath,
      [CLI_ENTRY, 'report', '--db', dbPath, '--json'],
      { encoding: 'utf8' }
    );
    const rep = JSON.parse(reportOut) as {
      ok: boolean;
      scorecard: { totalTrades: number; netPnlUsd: number };
    };
    assert.equal(rep.ok, true);
    assert.equal(rep.scorecard.totalTrades, 1);
    assert.equal(rep.scorecard.netPnlUsd, 98.76);

    const preOut = execFileSync(
      process.execPath,
      [
        CLI_ENTRY,
        'pretrade',
        '--symbol',
        'XAUUSD',
        '--side',
        'LONG',
        '--qty',
        '1',
        '--stop-ticks',
        '120',
        '--thesis',
        'London session liquidity sweep reclaim',
        '--db',
        dbPath,
        '--json'
      ],
      { encoding: 'utf8' }
    );
    const pre = JSON.parse(preOut) as {
      ok: boolean;
      audit: { symbol: string; thesisNote: string; remainingBufferAtEntry: number };
    };
    assert.equal(pre.ok, true);
    assert.equal(pre.audit.symbol, 'XAUUSD');
    assert.equal(pre.audit.thesisNote, 'London session liquidity sweep reclaim');
    assert.ok(pre.audit.remainingBufferAtEntry > 0);
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

test('evalshield CLI honors --preset on non-empty DB, rejects invalid preset, handles subcommand --help, lists all presets, and validates portfolio-check accountId', () => {
  const tempDir = mkdtempSync(join(tmpdir(), 'evalshield-cli-edge-'));
  const dbPath = join(tempDir, 'edge.sqlite');
  const untouchedDbPath = join(tempDir, 'untouched.sqlite');

  try {
    // 1. Top-level --help includes all 9 prop presets (incl. ftmo_100k_1step) + custom
    const topHelp = execFileSync(process.execPath, [CLI_ENTRY, '--help'], { encoding: 'utf8' });
    for (const presetId of [
      'topstep_50k',
      'topstep_150k',
      'apex_50k_intraday',
      'apex_50k_eod',
      'mffu_50k_starter',
      'ftmo_100k_2step',
      'ftmo_100k_1step',
      'tradeify_50k_growth',
      'tradeify_50k_straight',
      'custom'
    ]) {
      assert.ok(topHelp.includes(presetId), `Expected --help to list ${presetId}`);
    }

    // 2. check --help and check -h print subcommand help without running a check or creating a DB
    for (const helpFlag of ['--help', '-h']) {
      const res = spawnSync(process.execPath, [CLI_ENTRY, 'check', helpFlag, '--db', untouchedDbPath], {
        encoding: 'utf8'
      });
      assert.equal(res.status, 0);
      assert.ok(res.stdout.includes('evalshield check —'));
      assert.ok(res.stdout.includes('result.session.sessionAction'));
      assert.equal(existsSync(untouchedDbPath), false);
    }

    // 3. Invalid --preset on empty DB exits 1 with clear error, emits JSON on --json, and leaves ZERO .sqlite file
    const badPresetRes = spawnSync(
      process.execPath,
      [CLI_ENTRY, 'check', '--preset', 'nonexistent_firm', '--db', untouchedDbPath, '--json'],
      { encoding: 'utf8' }
    );
    assert.equal(badPresetRes.status, 1);
    assert.equal(existsSync(untouchedDbPath), false);
    const badPresetJson = JSON.parse(badPresetRes.stderr.trim()) as {
      ok: boolean;
      error: string;
      message: string;
    };
    assert.equal(badPresetJson.ok, false);
    assert.equal(badPresetJson.error, 'CLI_ERROR');
    assert.ok(badPresetJson.message.includes('Unknown --preset "nonexistent_firm"'));
    assert.ok(badPresetJson.message.includes('ftmo_100k_1step'));
    assert.equal(badPresetJson.message.includes('startingBalance'), false);

    // 4. First check creates default topstep_50k; subsequent explicit --preset ftmo_100k_1step MUST NOT be silently ignored
    const defaultCheck = JSON.parse(
      execFileSync(process.execPath, [CLI_ENTRY, 'check', '--skip-globex', '--db', dbPath, '--json'], {
        encoding: 'utf8'
      })
    ) as { result: { floor: number } };
    assert.equal(defaultCheck.result.floor, 48_000);

    const ftmoCheck = JSON.parse(
      execFileSync(
        process.execPath,
        [CLI_ENTRY, 'check', '--preset', 'ftmo_100k_1step', '--symbol', 'XAUUSD', '--stop-ticks', '200', '--skip-globex', '--db', dbPath, '--json'],
        { encoding: 'utf8' }
      )
    ) as { result: { floor: number } };
    assert.equal(ftmoCheck.result.floor, 90_000);

    // 5. portfolio-check validates missing accountId cleanly, emits JSON on --json, and leaves ZERO .sqlite file
    const badPortfolioRes = spawnSync(
      process.execPath,
      [
        CLI_ENTRY,
        'portfolio-check',
        '--positions',
        JSON.stringify([
          { account: 'acc-1', symbol: 'ES', side: 'LONG', qty: 1 },
          { account: 'acc-2', symbol: 'ES', side: 'SHORT', qty: 1 }
        ]),
        '--db',
        untouchedDbPath,
        '--json'
      ],
      { encoding: 'utf8' }
    );
    assert.equal(badPortfolioRes.status, 1);
    assert.equal(existsSync(untouchedDbPath), false);
    const badPortfolioJson = JSON.parse(badPortfolioRes.stderr.trim()) as {
      ok: boolean;
      error: string;
      message: string;
    };
    assert.equal(badPortfolioJson.ok, false);
    assert.equal(badPortfolioJson.error, 'CLI_ERROR');
    assert.ok(badPortfolioJson.message.includes('accountId'));

    // 6. serve rejects non-loopback bind without token BEFORE creating .sqlite file
    const badServeRes = spawnSync(
      process.execPath,
      [CLI_ENTRY, 'serve', '--host', '0.0.0.0', '--port', '14299', '--db', untouchedDbPath, '--json'],
      { encoding: 'utf8' }
    );
    assert.equal(badServeRes.status, 1);
    assert.equal(existsSync(untouchedDbPath), false);
    const badServeJson = JSON.parse(badServeRes.stderr.trim()) as {
      ok: boolean;
      error: string;
      message: string;
    };
    assert.equal(badServeJson.ok, false);
    assert.equal(badServeJson.error, 'CLI_ERROR');
    assert.ok(badServeJson.message.includes('non-loopback'));

    // 7. Weekend STAND_DOWN reflects STAND_DOWN in human summary header instead of [GREEN]
    const weekendHuman = execFileSync(
      process.execPath,
      [CLI_ENTRY, 'check', '--now-utc', '2026-11-28T14:00:00Z', '--db', dbPath],
      { encoding: 'utf8' }
    ).trim();
    assert.ok(weekendHuman.startsWith('[STAND_DOWN]'), `Expected [STAND_DOWN] prefix, got: ${weekendHuman}`);
    assert.ok(weekendHuman.includes('Session: STAND_DOWN'));

    // 8. Bundled examples/sample-trades.csv imports cleanly via CLI without ENOENT
    const sampleCsvPath = join(__dirname, '..', '..', '..', '..', 'examples', 'sample-trades.csv');
    const sampleDbPath = join(tempDir, 'sample-import.sqlite');
    const sampleImp = JSON.parse(
      execFileSync(
        process.execPath,
        [CLI_ENTRY, 'import', '--file', sampleCsvPath, '--format', 'auto', '--db', sampleDbPath, '--json'],
        { encoding: 'utf8' }
      )
    ) as { ok: boolean; importedExecutions: number; pairedTradesCount: number };
    assert.equal(sampleImp.ok, true);
    assert.equal(sampleImp.importedExecutions, 4);
    assert.equal(sampleImp.pairedTradesCount, 2);
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});
