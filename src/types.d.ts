export type CloudflaredProtocol = 'auto' | 'quic' | 'http2';
export type CloudflaredRegion = '' | 'us';

export interface ConfigType {
  debug: boolean;
  port: number;
  middle_port: number;
  core_path: string;
  disable_exit_protect: boolean;

  protocol: string;
  network: string;
  uuid: string;
  decryption: string;
  path: string;

  xhttp_extra?: {
    xPaddingBytes?: string;
    scMaxEachPostBytes?: string;
    scStreamUpServerSecs?: string;
  };

  tls_enabled: boolean;
  tls_key?: string;
  tls_cert?: string;

  warp_add_ipv4: boolean;
  warp_add_ipv6: boolean;
  warp_ipv4: string;
  warp_ipv6?: string;
  warp_reserved: number[] | string;
  warp_publicKey: string;
  warp_secretKey?: string;
  warp_endpoint: string;
  warp_routing: string;

  cloudflared_enabled: boolean;
  cloudflared_path: string;
  cloudflared_protocol: CloudflaredProtocol;
  cloudflared_region?: CloudflaredRegion;
  cloudflared_access_token?: string;
}

export type configType = ConfigType;
