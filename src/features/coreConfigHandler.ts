interface StreamType {
  network: string;
  security: string;
  path?: string;
  xhttpSettings?: any;
  realitySettings?: any;
  wsSettings?: any;
  httpupgradeSettings?: any;
}

interface Inbound {
  listen: string;
  port: number;
  protocol: string;
  sniffing: {
    enabled: boolean;
    destOverride: string[];
    routeOnly: boolean;
  };
  settings: {
    clients: Array<{
      id: string;
      email: string;
      flow?: string;
    }>;
    decryption: string;
  };
  streamSettings: StreamType;
  tag: string;
}

interface UIServerConfig {
  InboundAddress: string;
  InboundPort: number;
  InboundProtocol: string;
  sniffingEnabled: boolean;
  InboundUUID: string;
  InboundStreamType: 'raw' | 'xhttp' | 'kcp' | 'grpc' | 'ws' | 'httpupgrade' | 'hysteria';
  InboundDecryption?: string;
  InboundFlow?: '' | 'xtls-rprx-vision';
  InboundStreamSecurity: 'none' | 'tls' | 'reality';
  InboundPath: string;
  InboundXHTTPMode?: 'auto' | 'packet-up' | 'stream-up' | 'stream-one';
  InboundXHTTPExtra?: any;
  InboundRealityExtra?: any;
  InboundCustom?: any;
  DnsServerCustom?: any;
  RoutingCustom?: any;
  OutboundCustom?: any;
}

interface CoreConfig {
  log: {
    access: string;
    error: string;
    loglevel: string;
  };
  api: {
    tag: string;
    services: string[];
  };
  inbounds: Inbound[];
  outbounds: any[];
  routing: any;
  dns: {
    servers: string[];
  };
}

export default class CoreConfigHandler {
  generateServerConfig(config: UIServerConfig): CoreConfig {
    return {
      log: {
        access: '',
        error: '',
        loglevel: 'warning',
      },
      api: {
        tag: 'api',
        services: [],
      },
      inbounds: config.InboundCustom ? [] : [this.buildInbound(config)],
      outbounds: config.OutboundCustom || this.buildDefaultOutbounds(),
      routing: config.RoutingCustom || this.buildDefaultRouting(),
      dns: {
        servers: config.DnsServerCustom || ['https+local://1.1.1.1/dns-query', '8.8.8.8'],
      },
    };
  }

  private buildInbound(config: UIServerConfig): Inbound {
    const streamSettings: StreamType = {
      network: config.InboundStreamType,
      security: config.InboundStreamSecurity,
    };

    if (config.InboundStreamType === 'xhttp') {
      streamSettings.xhttpSettings = {
        path: config.InboundPath,
        mode: config.InboundXHTTPMode,
        extra: config.InboundXHTTPExtra,
      };
    }

    if (config.InboundStreamSecurity === 'reality') {
      streamSettings.realitySettings = config.InboundRealityExtra;
    }

    return {
      listen: config.InboundAddress,
      port: config.InboundPort,
      protocol: config.InboundProtocol,
      sniffing: {
        enabled: config.sniffingEnabled,
        destOverride: ['http', 'tls', 'quic'],
        routeOnly: true,
      },
      settings: {
        clients: [
          {
            id: config.InboundUUID,
            email: 'user@example.com',
            flow: config.InboundFlow,
          },
        ],
        decryption: config.InboundDecryption || 'none',
      },
      streamSettings,
      tag: 'main',
    };
  }

  private buildDefaultOutbounds() {
    return [
      { protocol: 'freedom', settings: {} },
      { protocol: 'blackhole', settings: {}, tag: 'blocked' },
    ];
  }

  private buildDefaultRouting() {
    return {
      domainStrategy: 'AsIs',
      rules: [
        { inboundTag: ['api'], outboundTag: 'api', type: 'field' },
        { outboundTag: 'blocked', protocol: ['bittorrent'], type: 'field' },
      ],
    };
  }
}
