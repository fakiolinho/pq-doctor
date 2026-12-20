import * as React from 'react';
import {
  Alert,
  Box,
  Button,
  Checkbox,
  Chip,
  Container,
  Divider,
  FormControlLabel,
  LinearProgress,
  Link,
  Paper,
  Stack,
  Tab,
  Tabs,
  TextField,
  Typography,
} from '@mui/material';
import { createDockerDesktopClient } from '@docker/extension-api-client';

const ddClient = createDockerDesktopClient();

type Status = 'pq' | 'partial' | 'not_pq' | 'unknown' | 'info';

interface Item {
  name: string;
  detail?: string;
  status?: Status;
}

interface FixStep {
  text: string;
  code?: string;
}

interface Fix {
  summary: string;
  steps: FixStep[];
  verify?: string;
}

interface Finding {
  id?: string;
  layer: string;
  status: Status;
  detail: string;
  check?: string;
  fix?: Fix;
  items?: Item[];
}

interface Report {
  scope: string;
  asset: string;
  version?: string;
  coverage?: { pq: number; total: number; percent: number | null };
  counts?: Record<string, number>;
  findings: Finding[];
}

interface ExecOutput {
  stdout: string;
  stderr: string;
  code?: number;
}

function hostBinary(): string {
  const platform = ddClient.host?.platform ?? 'linux';
  const arch = ddClient.host?.arch ?? 'amd64';
  const arm = arch === 'arm64' || arch === 'aarch64';
  if (platform === 'win32') {
    return arm ? 'pq-doctor-aarch64.exe' : 'pq-doctor-x86_64.exe';
  }
  if (platform === 'darwin') {
    return arm ? 'pq-doctor-arm64' : 'pq-doctor-x86_64';
  }
  return arm ? 'pq-doctor-aarch64' : 'pq-doctor-x86_64';
}

async function runHost(args: string[]): Promise<ExecOutput> {
  const host = ddClient.extension.host;
  if (!host) {
    throw new Error('The pq-doctor host binary is not available in this extension.');
  }
  const result = await host.cli.exec(hostBinary(), args);
  return {
    stdout: result.stdout ?? '',
    stderr: result.stderr ?? '',
    code: result.code,
  };
}

function parseReport(res: ExecOutput): { report: Report; raw: string } {
  const raw = res.stdout.trim();
  if (!raw) {
    throw new Error(res.stderr.trim() || `pq-doctor exited with code ${res.code ?? 'unknown'}`);
  }
  try {
    return { report: JSON.parse(raw) as Report, raw };
  } catch {
    throw new Error(res.stderr.trim() || raw.slice(0, 600));
  }
}

function external(url: string) {
  ddClient.host?.openExternal(url);
}

function statusLabel(status: Status): string {
  switch (status) {
    case 'pq':
      return 'PQ ready';
    case 'partial':
      return 'partly ready';
    case 'not_pq':
      return 'not PQ ready';
    case 'unknown':
      return 'unknown';
    case 'info':
      return 'info';
  }
}

function statusColor(status: Status): 'success' | 'warning' | 'error' | 'default' | 'info' {
  switch (status) {
    case 'pq':
      return 'success';
    case 'partial':
      return 'warning';
    case 'not_pq':
      return 'error';
    case 'unknown':
      return 'warning';
    case 'info':
      return 'info';
  }
}

function FindingCard({ finding }: { finding: Finding }) {
  return (
    <Paper variant="outlined" sx={{ p: 2 }}>
      <Stack direction="row" spacing={1.5} alignItems="flex-start">
        <Chip
          label={statusLabel(finding.status)}
          color={statusColor(finding.status)}
          size="small"
          sx={{ minWidth: 112, flexShrink: 0 }}
        />
        <Box sx={{ flex: 1, minWidth: 0 }}>
          <Typography variant="subtitle1" fontWeight={600} sx={{ lineHeight: 1.3 }}>
            {finding.layer}
          </Typography>
          <Typography variant="body2" color="text.secondary" sx={{ mt: 0.5, whiteSpace: 'pre-wrap' }}>
            {finding.detail}
          </Typography>
          {finding.items && finding.items.length > 0 ? (
            <Box component="details" sx={{ mt: 1 }}>
              <Typography component="summary" variant="body2" sx={{ cursor: 'pointer', color: 'primary.main' }}>
                {finding.items.length} location{finding.items.length === 1 ? '' : 's'}
              </Typography>
              <Box component="ul" sx={{ m: 0, mt: 0.5, pl: 3 }}>
                {finding.items.map((item, i) => (
                  <li key={`${item.name}-${i}`}>
                    <Typography variant="caption" component="span" sx={{ fontFamily: 'monospace' }}>
                      {item.name}
                    </Typography>
                    {item.detail ? (
                      <Typography variant="caption" color="text.secondary" component="span">
                        {' '}
                        — {item.detail}
                      </Typography>
                    ) : null}
                  </li>
                ))}
              </Box>
            </Box>
          ) : null}
          {finding.fix ? (
            <Box sx={{ mt: 1.5, p: 1.5, borderRadius: 1, bgcolor: 'action.hover' }}>
              <Typography variant="subtitle2">Fix plan</Typography>
              <Typography variant="body2" sx={{ mt: 0.5 }}>
                {finding.fix.summary}
              </Typography>
              <Box component="ol" sx={{ m: 0, mt: 1, pl: 2.5 }}>
                {finding.fix.steps.map((step, i) => (
                  <li key={i} style={{ marginBottom: 6 }}>
                    <Typography variant="body2" component="span">
                      {step.text}
                    </Typography>
                    {step.code ? (
                      <Box
                        component="pre"
                        sx={{
                          m: 0,
                          mt: 0.5,
                          p: 1,
                          borderRadius: 1,
                          bgcolor: 'background.default',
                          overflowX: 'auto',
                          fontFamily: 'monospace',
                          fontSize: '0.78rem',
                          whiteSpace: 'pre-wrap',
                        }}
                      >
                        {step.code}
                      </Box>
                    ) : null}
                  </li>
                ))}
              </Box>
              {finding.fix.verify ? (
                <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mt: 1 }}>
                  Verify: <code>{finding.fix.verify}</code>
                </Typography>
              ) : null}
            </Box>
          ) : null}
        </Box>
      </Stack>
    </Paper>
  );
}

function ReportView({ report }: { report: Report }) {
  const cov = report.coverage;
  const counts = report.counts;
  const coverageText =
    cov && cov.percent !== null
      ? `${cov.pq} of ${cov.total} judged layers PQ ready (${cov.percent}%)`
      : undefined;
  return (
    <Box sx={{ mt: 2 }}>
      <Paper variant="outlined" sx={{ p: 2 }}>
        <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
          <Typography variant="h6" sx={{ mr: 0.5 }}>
            {report.asset}
          </Typography>
          <Chip label={report.scope} size="small" variant="outlined" />
          {report.version ? <Chip label={`pq-doctor ${report.version}`} size="small" variant="outlined" /> : null}
          {counts ? (
            <>
              {counts.not_pq ? <Chip label={`${counts.not_pq} not PQ`} color="error" size="small" /> : null}
              {counts.partial ? <Chip label={`${counts.partial} partial`} color="warning" size="small" /> : null}
              {counts.unknown ? <Chip label={`${counts.unknown} unknown`} color="warning" size="small" variant="outlined" /> : null}
              {counts.pq ? <Chip label={`${counts.pq} PQ ready`} color="success" size="small" /> : null}
              {counts.info ? <Chip label={`${counts.info} info`} color="info" size="small" variant="outlined" /> : null}
            </>
          ) : null}
        </Stack>
        {coverageText ? (
          <Typography variant="body2" color="text.secondary" sx={{ mt: 1 }}>
            {coverageText}
          </Typography>
        ) : null}
      </Paper>
      <Stack spacing={1.5} sx={{ mt: 2 }}>
        {report.findings.length === 0 ? (
          <Alert severity="info">No findings to report.</Alert>
        ) : (
          report.findings.map((f, i) => <FindingCard key={f.id ?? `${f.layer}-${i}`} finding={f} />)
        )}
      </Stack>
    </Box>
  );
}

export function App() {
  const [tab, setTab] = React.useState(0);
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState('');
  const [report, setReport] = React.useState<Report | null>(null);
  const [online, setOnline] = React.useState(false);
  const [repoPath, setRepoPath] = React.useState('');
  const [target, setTarget] = React.useState('https://example.com');
  const [diff, setDiff] = React.useState('');

  const run = async (fn: () => Promise<void>) => {
    setBusy(true);
    setError('');
    try {
      await fn();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const scanHost = () =>
    run(async () => {
      setDiff('');
      const args = ['scan', '--json', '--color', 'never'];
      if (online) args.push('--online');
      const parsed = parseReport(await runHost(args));
      setReport(parsed.report);
    });

  const auditRepo = () =>
    run(async () => {
      setDiff('');
      const path = repoPath.trim() || '.';
      const parsed = parseReport(await runHost(['code', path, '--json', '--color', 'never']));
      setReport(parsed.report);
    });

  const chooseRepo = async () => {
    try {
      const result = await ddClient.desktopUI.dialog.showOpenDialog({
        properties: ['openDirectory'],
      });
      if (!result.canceled && result.filePaths.length > 0) {
        setRepoPath(result.filePaths[0]);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  const showSafeDiff = () =>
    run(async () => {
      const path = repoPath.trim() || '.';
      const res = await runHost(['code', path, '--diff']);
      if (!res.stdout.trim() && res.stderr.trim()) throw new Error(res.stderr.trim());
      setDiff(res.stdout.trim() || 'No safe fixes found.');
    });

  const probeTarget = () =>
    run(async () => {
      setDiff('');
      const value = target.trim();
      if (!value) throw new Error('Enter an endpoint, for example https://example.com');
      const parsed = parseReport(await runHost(['probe', value, '--json', '--color', 'never']));
      setReport(parsed.report);
    });

  return (
    <Container maxWidth="lg" sx={{ py: 3 }}>
      <Stack direction="row" justifyContent="space-between" alignItems="flex-start" spacing={2}>
        <Box>
          <Typography variant="h4" fontWeight={600}>
            pq-doctor
          </Typography>
          <Typography variant="body2" color="text.secondary">
            Post-quantum readiness, layer by layer. Read-only and offline by default.
          </Typography>
        </Box>
        <Stack direction="row" spacing={2} sx={{ pt: 0.5 }}>
          <Link
            href="https://fakiolinho.github.io/pq-doctor/"
            onClick={(e) => {
              e.preventDefault();
              external('https://fakiolinho.github.io/pq-doctor/');
            }}
          >
            Docs
          </Link>
          <Link
            href="https://github.com/fakiolinho/pq-doctor"
            onClick={(e) => {
              e.preventDefault();
              external('https://github.com/fakiolinho/pq-doctor');
            }}
          >
            GitHub
          </Link>
        </Stack>
      </Stack>

      <Tabs value={tab} onChange={(_, newValue: number) => setTab(newValue)} sx={{ mt: 2, borderBottom: 1, borderColor: 'divider' }}>
        <Tab label="This host" />
        <Tab label="Repository" />
        <Tab label="Probe endpoint" />
      </Tabs>

      {busy ? <LinearProgress sx={{ mt: 1 }} /> : null}
      {error ? (
        <Alert severity="error" sx={{ mt: 2 }} onClose={() => setError('')}>
          {error}
        </Alert>
      ) : null}

      {tab === 0 ? (
        <Box sx={{ mt: 2 }}>
          <Typography variant="body2" color="text.secondary">
            Audits this machine: TLS libraries, local services, SSH, databases, outbound runtimes and developer tools.
          </Typography>
          <Stack direction="row" spacing={2} alignItems="center" sx={{ mt: 1.5 }}>
            <Button variant="contained" onClick={scanHost} disabled={busy}>
              Scan this host
            </Button>
            <FormControlLabel
              control={<Checkbox checked={online} onChange={(e) => setOnline(e.target.checked)} />}
              label="Include --online outbound checks"
            />
          </Stack>
        </Box>
      ) : null}

      {tab === 1 ? (
        <Box sx={{ mt: 2 }}>
          <Typography variant="body2" color="text.secondary">
            Audits a repository's source code (all supported stacks): TLS pins, database TLS defaults, outbound call sites and PQ crypto use.
          </Typography>
          <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1.5} alignItems={{ sm: 'center' }} sx={{ mt: 1.5 }}>
            <TextField
              label="Repository or subdirectory"
              size="small"
              fullWidth
              value={repoPath}
              onChange={(e) => setRepoPath(e.target.value)}
              placeholder="."
            />
            <Button variant="outlined" onClick={chooseRepo} disabled={busy}>
              Choose…
            </Button>
            <Button variant="contained" onClick={auditRepo} disabled={busy}>
              Audit repository
            </Button>
            <Button variant="outlined" onClick={showSafeDiff} disabled={busy}>
              Show safe fixes
            </Button>
          </Stack>
          {diff ? (
            <Paper variant="outlined" sx={{ mt: 2, p: 2 }}>
              <Typography variant="subtitle2">Safe fixes diff</Typography>
              <Divider sx={{ my: 1 }} />
              <Box
                component="pre"
                sx={{
                  m: 0,
                  p: 1.5,
                  borderRadius: 1,
                  bgcolor: 'background.default',
                  overflowX: 'auto',
                  fontFamily: 'monospace',
                  fontSize: '0.78rem',
                  whiteSpace: 'pre-wrap',
                }}
              >
                {diff}
              </Box>
            </Paper>
          ) : null}
        </Box>
      ) : null}

      {tab === 2 ? (
        <Box sx={{ mt: 2 }}>
          <Typography variant="body2" color="text.secondary">
            Probes an endpoint for TLS, SSH, QUIC, IKEv2, LDAP, SMTP or a database protocol and reports the negotiated group.
          </Typography>
          <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1.5} alignItems={{ sm: 'center' }} sx={{ mt: 1.5 }}>
            <TextField
              label="Endpoint"
              size="small"
              fullWidth
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder="https://example.com or postgres://db.example:5432"
            />
            <Button variant="contained" onClick={probeTarget} disabled={busy}>
              Probe
            </Button>
          </Stack>
        </Box>
      ) : null}

      {report ? <ReportView report={report} /> : null}
    </Container>
  );
}
