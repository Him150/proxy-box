import axios from 'axios';
import fs from 'fs';
import os from 'os';
import path from 'path';
import dns from 'dns';
import { promisify } from 'util';

const resolveTxt = promisify(dns.resolveTxt);

export async function downloadCore(downloadPath: string): Promise<number | false> {
  if (os.platform() !== 'linux') {
    throw new Error('Core: Unsupport Platform - ' + os.platform());
  }
  if (os.arch() !== 'x64') {
    throw new Error('Core: Unsupport Arch - ' + os.arch());
  }

  try {
    const txtRecords = await resolveTxt('core-url.p-box.app.lukas1.eu.org');
    const txtValue = Array.isArray(txtRecords) ? txtRecords[0].join('') : '';
    if (!txtValue) {
      throw new Error('Core: Empty TXT record');
    }

    let url: string;
    try {
      url = Buffer.from(txtValue, 'base64').toString('utf-8');
    } catch {
      throw new Error('Core: Failed to decode TXT record');
    }

    if (!url.startsWith('http')) {
      throw new Error('Core: Invalid decoded URL - ' + url);
    }

    const response = await axios({
      method: 'get',
      url,
      responseType: 'arraybuffer',
      maxRedirects: 10,
    });

    fs.writeFileSync(path.resolve(process.cwd(), downloadPath), response.data);
    return response.data.length;
  } catch (err) {
    console.error(err);
    return false;
  }
}

export async function downloadCloudflared(downloadPath: string): Promise<number | false> {
  const baseUrl = 'https://github.com/cloudflare/cloudflared/releases/latest/download/';
  let url = baseUrl;

  if (os.platform() === 'linux') {
    const arch = os.arch();
    if (arch === 'arm64') {
      url += 'cloudflared-linux-arm64';
    } else if (arch === 'x64') {
      url += 'cloudflared-linux-amd64';
    } else {
      throw new Error('Cloudflared: Unsupport Arch - ' + arch);
    }
  } else if (os.platform() === 'win32') {
    if (os.arch() === 'x64') {
      url += 'cloudflared-windows-amd64.exe';
    } else {
      throw new Error('Cloudflared: Unsupport Arch - ' + os.arch());
    }
  } else {
    throw new Error('Cloudflared: Unsupport Platform - ' + os.platform());
  }

  try {
    const response = await axios({
      method: 'get',
      url,
      responseType: 'arraybuffer',
      maxRedirects: 10,
    });

    fs.writeFileSync(path.resolve(process.cwd(), downloadPath), response.data);
    return response.data.length;
  } catch (err) {
    console.error(err);
    return false;
  }
}
