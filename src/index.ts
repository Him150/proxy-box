import express from 'express';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { createProxyMiddleware } from 'http-proxy-middleware';
import dotenv from 'dotenv';
import { downloadCore, downloadCloudflared } from './features/download';
import { configType } from './types';
import { getConfig } from './features/config';
import { startCore, startCloudflared } from './features/start';
import { listenPort } from './features/listenPort';

dotenv.config();

let config: configType;
let pidCore = NaN;
let pidCloudflared = NaN;

const app = express();
app.disable('x-powered-by');

function setupRoutes(app: express.Express) {
  app.get('/generate_204', (_req, res) => {
    res.status(200).send('');
  });

  app.get('/generate_200{*any}', (_req, res) => {
    res.status(200).send('');
  });
}

function setupProxy(app: express.Express, config: configType) {
  app.use(
    config.path,
    createProxyMiddleware({
      target: `http://127.0.0.1:${config.middle_port}${config.network === 'ws' ? '' : config.path}`,
      changeOrigin: true,
      ws: true,
      logger: {
        info: () => {},
        warn: () => {},
        error: (msg: any) => console.log(msg),
      },
    }),
  );

  app.use(async (_req, res, _next) => {
    await proxyRemotePage(res, 'https://404.mise.eu.org/');
  });
}

async function proxyRemotePage(res: express.Response, url: string, contentType = 'text/html; charset=utf-8') {
  try {
    const r = await fetch(url);
    res.status(r.status);
    res.setHeader('Content-Type', contentType);
    const text = await r.text();
    res.send(text);
  } catch (err: any) {
    res.status(502).send(`Remote page fetch failed: ${err.message}`);
  }
}

async function ensureBinary(
  name: string,
  binaryPath: string,
  downloader: (path: string) => Promise<number | false>,
) {
  const fullPath = path.resolve(process.cwd(), binaryPath);

  if (fs.existsSync(fullPath)) {
    console.log('[Initialization]', `${name} Already Exist`);
    return;
  }

  const result = await downloader(binaryPath);
  if (result) {
    console.log('[Initialization]', `${name} Download Success`, `${Math.round((Number(result) / 1024 / 1024) * 10) / 10} MB`);
  } else {
    console.log('[Initialization]', `${name} Download Failed`);
  }
}

async function startCoreProcess(config: configType) {
  await ensureBinary('Core', config.core_path, downloadCore);

  const result = await startCore(config);
  if (result.success) {
    pidCore = result.pid!;
    console.log('[Main]', 'Core Start Success');
  } else {
    console.log('[Main]', 'Core Start Failed:', result.error);
    if (!config.disable_exit_protect) process.exit(1);
  }
}

async function startCloudflaredProcess(config: configType) {
  if (!config.cloudflared_enabled) return;

  await ensureBinary('Cloudflared', config.cloudflared_path, downloadCloudflared);

  const result = await startCloudflared(config);
  if (result.success) {
    pidCloudflared = result.pid!;
    console.log('[Main]', 'Cloudflared Start Success');
  } else {
    console.log('[Main]', 'Cloudflared Start Failed:', result.error);
    if (!config.disable_exit_protect) process.exit(1);
  }
}

async function start(noListenPort = false) {
  console.log('[OS Info]', `${os.platform()} ${os.arch()}`);

  await startCloudflaredProcess(config);
  await startCoreProcess(config);

  if (!noListenPort) listenPort(config, app);
}

(async () => {
  config = await getConfig();
  setupRoutes(app);
  setupProxy(app, config);
  start();
})();
