import os from 'os';
import path from 'path';
import cp from 'child_process';
import stream from 'stream';
import CoreConfigHandler from './coreConfigHandler';
import { configType } from '../types';

interface StartResult {
  success: boolean;
  pid?: number;
  error?: Error;
}

async function chmodIfNeeded(filePath: string): Promise<void> {
  if (os.platform() !== 'linux') {
    return;
  }

  return new Promise((resolve) => {
    const fullPath = path.resolve(process.cwd(), filePath);
    const processC = cp.spawn('chmod', ['+x', fullPath]);
    processC.on('close', () => {
      console.log('[Initialization]', `${path.basename(filePath)} chmod Completed`);
      setTimeout(resolve, 100);
    });
  });
}

export async function startCore(config: configType): Promise<StartResult> {
  const extra = buildWarpConfig(config);

  const configObj = new CoreConfigHandler().generateServerConfig({
    InboundAddress: '127.0.0.1',
    InboundPort: config.middle_port,
    InboundProtocol: config.protocol,
    sniffingEnabled: true,
    InboundUUID: config.uuid,
    InboundStreamType: config.network as any,
    InboundDecryption: config.decryption,
    InboundStreamSecurity: 'none',
    InboundPath: config.path,
    InboundXHTTPExtra: config.xhttp_extra,
    ...extra,
  });

  await chmodIfNeeded(config.core_path);

  const corePath = path.resolve(process.cwd(), config.core_path);
  const processC = cp.spawn(corePath, ['-c', 'stdin:']);

  processC.on('exit', (code, signal) => {
    console.log('[Main]', `Core exited with code ${code}, signal ${signal}`);
    if (!config.disable_exit_protect) process.exit(1);
  });

  const configJson = JSON.stringify(configObj, null, '');
  const stdInStream = new stream.Readable();
  stdInStream.push(configJson);
  stdInStream.push(null);
  stdInStream.pipe(processC.stdin);

  return new Promise((resolve) => {
    processC.stdout.on('data', (data) => {
      if (config.debug) console.log(data.toString().trim());
      if (/\[Warning\] core: .* started/.test(data)) {
        resolve({ success: true, pid: processC.pid });
      }
    });
    processC.on('error', (error) => {
      resolve({ success: false, error });
    });
  });
}

export async function startCloudflared(config: configType): Promise<StartResult> {
  await chmodIfNeeded(config.cloudflared_path);

  const args = buildCloudflaredArgs(config);
  const cloudflaredPath = path.resolve(process.cwd(), config.cloudflared_path);
  const processC = cp.spawn(cloudflaredPath, ['tunnel', '--no-autoupdate', ...args]);

  processC.on('exit', (code, signal) => {
    console.log('[Main]', `Cloudflared exited with code ${code}, signal ${signal}`);
    if (!config.disable_exit_protect) process.exit(1);
  });

  return new Promise((resolve) => {
    processC.stderr.on('data', (data) => {
      const output = data.toString();

      if (/Registered tunnel connection/.test(data)) {
        const match = output.match(/(?<=Registered tunnel connection).*/);
        if (match) {
          console.log('[Cloudflared Info]', match[0].trim());
        }
      } else if (!config.cloudflared_access_token && /https:\/\/.*[a-z]+cloudflare.com/.test(data)) {
        const match = output.match(/(?<=https:\/\/).*[a-z]+cloudflare.com/);
        if (match) {
          console.log('[Cloudflared Config]', `Domain: ${match[0]}`);
        }
      } else if (config.debug) {
        console.log(output.trim());
      }

      resolve({ success: true, pid: processC.pid });
    });

    processC.on('error', (error) => {
      console.log('[Cloudflared Error]', error);
      resolve({ success: false, error });
    });
  });
}

function buildWarpConfig(config: configType) {
  if (!(config.warp_add_ipv4 || config.warp_add_ipv6) || !config.warp_secretKey || !config.warp_ipv6) {
    return {};
  }

  let domainStrategy = 'IPIfNonMatch';
  let ipRules: any[] = [
    {
      type: 'field',
      ip: ['0.0.0.0/0'],
      outboundTag: config.warp_add_ipv4 ? 'wireguard' : 'direct',
    },
    {
      type: 'field',
      ip: ['::/0'],
      outboundTag: config.warp_add_ipv6 ? 'wireguard' : 'direct',
    },
  ];

  if (config.warp_add_ipv4 && config.warp_add_ipv6) {
    domainStrategy = 'AsIs';
    ipRules = [
      {
        type: 'field',
        port: '0-65535',
        outboundTag: 'wireguard',
      },
    ];
  }

  return {
    OutboundCustom: [
      { protocol: 'freedom', settings: {}, tag: 'direct' },
      { protocol: 'blackhole', settings: {}, tag: 'blocked' },
      {
        protocol: 'wireguard',
        settings: {
          kernelMode: false,
          secretKey: config.warp_secretKey,
          address: [`${config.warp_ipv4}/32`, `${config.warp_ipv6}/128`],
          peers: [
            {
              publicKey: config.warp_publicKey,
              endpoint: config.warp_endpoint,
            },
          ],
          reserved: config.warp_reserved,
          mtu: 1420,
        },
        tag: 'wireguard',
      },
    ],
    RoutingCustom: {
      domainStrategy,
      rules: [
        ...ipRules,
        {
          outboundTag: 'blocked',
          protocol: ['bittorrent'],
          type: 'field',
        },
      ],
    },
    DnsServerCustom: ['tcp+local://8.8.8.8'],
  };
}

function buildCloudflaredArgs(config: configType): string[] {
  if (config.cloudflared_access_token) {
    console.log('[Cloudflared Config]', 'Domain: Custom Token');
    return ['run', '--token', config.cloudflared_access_token];
  }

  const args = ['--url', `http://localhost:${config.port}`];

  if (config.cloudflared_protocol) {
    args.push('--protocol', config.cloudflared_protocol);
  }
  if (config.cloudflared_region) {
    args.push('--region', config.cloudflared_region);
  }

  return args;
}
