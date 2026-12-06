import 'dart:convert';
import 'dart:typed_data';

/// 把 v2rayN / v2rayNG 订阅（base64 或裸 URI 列表）转换成 mihomo 可读的配置。
///
/// 输出为 JSON 文本：JSON 是 YAML 的子集，mihomo 的 yaml 解析器可直接读取。
/// 支持 ss / vmess / vless / trojan / hysteria2(hy2) / tuic；
/// ssr 与 wireguard 这类需要额外复杂参数的链接直接跳过，不计入节点。
class V2Sub {
  static final RegExp _schemeRe = RegExp(
    r'^(ss|ssr|vmess|vless|trojan|hysteria2|hy2|hysteria|tuic|wireguard|wg)://',
  );

  /// 订阅内容不是 URI 列表时原样返回；是的话返回转换后的配置字节。
  static Uint8List convertIfNeeded(Uint8List bytes) {
    String text;
    try {
      text = utf8.decode(bytes, allowMalformed: true);
    } catch (_) {
      return bytes;
    }
    if (!_isUriList(text)) {
      return bytes;
    }
    final config = convert(text);
    if (config == null) {
      return bytes;
    }
    return Uint8List.fromList(utf8.encode(config));
  }

  static bool _isUriList(String text) {
    final trimmed = text.trim();
    if (trimmed.isEmpty) {
      return false;
    }
    final lower = trimmed.toLowerCase();
    if (lower.contains('proxies:') ||
        lower.contains('proxy-groups:') ||
        lower.contains('proxy-providers:')) {
      return false;
    }
    final lines = _splitLines(trimmed);
    if (lines.isEmpty) {
      return false;
    }
    if (_schemeRe.hasMatch(lines.first)) {
      return true;
    }
    if (lines.length == 1) {
      final decoded = _tryB64(lines.first);
      if (decoded != null) {
        final inner = _splitLines(decoded.trim());
        return inner.isNotEmpty && _schemeRe.hasMatch(inner.first);
      }
    }
    return false;
  }

  /// 返回可直接写入 profile 文件的配置文本；无可用节点时返回 null。
  static String? convert(String text) {
    var body = text.trim();
    var lines = _splitLines(body);
    if (lines.length == 1 && !_schemeRe.hasMatch(lines.first)) {
      final decoded = _tryB64(lines.first);
      if (decoded != null) {
        body = decoded.trim();
        lines = _splitLines(body);
      }
    }

    final proxies = <Map<String, dynamic>>[];
    final used = <String>{};
    for (final line in lines) {
      final uri = line.trim();
      if (uri.isEmpty || !_schemeRe.hasMatch(uri)) {
        continue;
      }
      Map<String, dynamic>? proxy;
      try {
        proxy = _parse(uri);
      } catch (_) {
        proxy = null;
      }
      if (proxy == null) {
        continue;
      }
      proxy['name'] = _uniqueName(proxy['name'] as String? ?? 'node', used);
      proxies.add(proxy);
    }
    if (proxies.isEmpty) {
      return null;
    }

    final names = proxies.map((p) => p['name'] as String).toList();
    final config = <String, dynamic>{
      'proxies': proxies,
      'proxy-groups': [
        <String, dynamic>{
          'name': '节点选择',
          'type': 'select',
          'proxies': <String>[...names, 'DIRECT'],
        },
      ],
      'rules': <String>['MATCH,节点选择'],
    };
    return const JsonEncoder().convert(_clean(config));
  }

  /// 去掉 C0/C1 控制字符（YAML 不允许出现，节点名/SNI 里常见脏数据）。
  static Object _clean(Object? value) {
    if (value is String) {
      return value.replaceAll(RegExp(r'[\x00-\x1f\x7f-\x9f]'), '');
    }
    if (value is Map) {
      final map = <String, Object>{};
      value.forEach((k, v) => map[k.toString()] = _clean(v));
      return map;
    }
    if (value is List) {
      return value.map((e) => _clean(e)).toList();
    }
    return value ?? '';
  }

  // ---------------------------------------------------------------- 工具

  static List<String> _splitLines(String text) => text
      .split(RegExp(r'\r?\n'))
      .map((e) => e.trim())
      .where((e) => e.isNotEmpty && !e.startsWith('#'))
      .toList();

  static String? _tryB64(String input) {
    var s = input.trim().replaceAll(RegExp(r'\s+'), '');
    if (s.isEmpty) {
      return null;
    }
    s = s.replaceAll('-', '+').replaceAll('_', '/');
    final mod = s.length % 4;
    if (mod == 2) {
      s = '${s}==';
    } else if (mod == 3) {
      s = '${s}=';
    } else if (mod != 0) {
      return null;
    }
    try {
      return utf8.decode(base64.decode(s), allowMalformed: true);
    } catch (_) {
      return null;
    }
  }

  static String? _b64String(String input) => _tryB64(input);

  static String _uniqueName(String raw, Set<String> used) {
    var name = raw.replaceAll(RegExp(r'[\x00-\x1f\x7f]'), ' ').trim();
    if (name.isEmpty) {
      name = 'node';
    }
    var candidate = name;
    var i = 2;
    while (used.contains(candidate)) {
      candidate = '$name $i';
      i++;
    }
    used.add(candidate);
    return candidate;
  }

  static String _q(Map<String, String> query, String key, [String fallback = '']) {
    final v = query[key];
    if (v == null || v.isEmpty) {
      return fallback;
    }
    return v;
  }

  static bool _flag(String value) =>
      value == '1' || value.toLowerCase() == 'true' || value.toLowerCase() == 'yes';

  static List<String> _list(String value) => value
      .split(',')
      .map((e) => e.trim())
      .where((e) => e.isNotEmpty)
      .toList();

  static int _port(String? raw, [int fallback = 0]) {
    final v = int.tryParse((raw ?? '').trim());
    if (v == null || v <= 0 || v > 65535) {
      return fallback;
    }
    return v;
  }

  static Map<String, String> _query(Uri uri) {
    final map = <String, String>{};
    uri.queryParameters.forEach((k, v) {
      map[k] = v;
    });
    return map;
  }

  static String _decodeComponent(String value) {
    try {
      return Uri.decodeComponent(value);
    } catch (_) {
      return value;
    }
  }

  static Map<String, dynamic>? _parse(String link) {
    final lower = link.toLowerCase();
    if (lower.startsWith('vmess://')) {
      return _vmess(link.substring(8));
    }
    if (lower.startsWith('vless://')) {
      return _vlessOrTrojan(link, 'vless');
    }
    if (lower.startsWith('trojan://')) {
      return _vlessOrTrojan(link, 'trojan');
    }
    if (lower.startsWith('ss://')) {
      return _ss(link.substring(5));
    }
    if (lower.startsWith('hysteria2://')) {
      return _hysteria2(link.substring('hysteria2://'.length));
    }
    if (lower.startsWith('hy2://')) {
      return _hysteria2(link.substring(6));
    }
    if (lower.startsWith('hysteria://')) {
      return _hysteria2(link.substring('hysteria://'.length));
    }
    if (lower.startsWith('tuic://')) {
      return _tuic(link.substring(7));
    }
    return null;
  }

  // ---------------------------------------------------------------- vmess

  static Map<String, dynamic>? _vmess(String payload) {
    final raw = payload.split('#').first;
    final decoded = _b64String(raw);
    if (decoded == null) {
      return null;
    }
    final obj = jsonDecode(decoded.replaceAll(RegExp(r'\s+'), ''));
    if (obj is! Map) {
      return null;
    }
    final map = <String, dynamic>{};
    obj.forEach((k, v) => map[k.toString()] = v);

    final server = (map['add'] ?? '').toString();
    final port = _port(map['port']?.toString());
    final uuid = (map['id'] ?? '').toString();
    if (server.isEmpty || port == 0 || uuid.isEmpty) {
      return null;
    }
    final net = (map['net'] ?? 'tcp').toString().toLowerCase();
    final tls = (map['tls'] ?? '').toString().toLowerCase();
    final host = (map['host'] ?? '').toString();
    final path = (map['path'] ?? '').toString();
    final sni = (map['sni'] ?? '').toString();

    final proxy = <String, dynamic>{
      'name': (map['ps'] ?? '$server:$port').toString(),
      'type': 'vmess',
      'server': server,
      'port': port,
      'uuid': uuid,
      'alterId': int.tryParse((map['aid'] ?? '0').toString()) ?? 0,
      'cipher': (map['scy'] ?? 'auto').toString().isEmpty
          ? 'auto'
          : (map['scy'] ?? 'auto').toString(),
      'udp': true,
    };
    if (tls == 'tls' || tls == 'reality' || tls == 'xtls') {
      proxy['tls'] = true;
      if (sni.isNotEmpty) {
        proxy['servername'] = sni;
      } else if (host.isNotEmpty) {
        proxy['servername'] = host;
      }
      proxy['skip-cert-verify'] = true;
      final fp = (map['fp'] ?? '').toString();
      if (fp.isNotEmpty && fp != 'unsafe') {
        proxy['client-fingerprint'] = fp;
      }
    }
    if (net == 'ws') {
      proxy['network'] = 'ws';
      proxy['ws-opts'] = <String, dynamic>{
        'path': path.isEmpty ? '/' : path,
        'headers': <String, String>{'Host': host.isEmpty ? server : host},
      };
    } else if (net == 'grpc') {
      proxy['network'] = 'grpc';
      proxy['grpc-opts'] = <String, dynamic>{
        'grpc-service-name': path.isEmpty ? host : path,
      };
    } else if (net == 'h2' || net == 'http') {
      proxy['network'] = 'h2';
      proxy['h2-opts'] = <String, dynamic>{
        'host': <String>[host.isEmpty ? server : host],
        'path': path.isEmpty ? '/' : path,
      };
    } else if (net == 'httpupgrade') {
      proxy['network'] = 'httpupgrade';
      proxy['http-upgrade-opts'] = <String, dynamic>{
        'path': path.isEmpty ? '/' : path,
        'headers': <String, String>{'Host': host.isEmpty ? server : host},
      };
    }
    return proxy;
  }

  // ---------------------------------------------------------- vless/trojan

  static Map<String, dynamic>? _vlessOrTrojan(String link, String type) {
    final uri = Uri.tryParse(link);
    if (uri == null) {
      return null;
    }
    final port = _port(uri.hasPort ? uri.port.toString() : null);
    if (uri.host.isEmpty || port == 0) {
      return null;
    }
    final query = _query(uri);
    final label = _decodeComponent(uri.fragment).trim();
    final security = _q(query, 'security', 'none').toLowerCase();
    final network = _q(query, 'type', 'tcp').toLowerCase();
    final sni = _q(query, 'sni', _q(query, 'peer', uri.host));
    final host = _q(query, 'host', '');
    final path = _q(query, 'path', '/');
    final serviceName = _q(query, 'serviceName', _q(query, 'service_name', ''));
    final flow = _q(query, 'flow', '');
    final fp = _q(query, 'fp', '');
    final pbk = _q(query, 'pbk', '');
    final sid = _q(query, 'sid', '');
    final alpn = _q(query, 'alpn', '');
    final insecure = _q(query, 'allowInsecure',
        _q(query, 'insecure', _q(query, 'allow_insecure', '0')));

    final credential = _decodeComponent(uri.userInfo);
    if (credential.isEmpty) {
      return null;
    }

    final proxy = <String, dynamic>{
      'name': label.isEmpty ? '${uri.host}:$port' : label,
      'type': type,
      'server': uri.host,
      'port': port,
      'udp': true,
    };
    if (type == 'vless') {
      proxy['uuid'] = credential;
    } else {
      proxy['password'] = credential;
    }

    final tlsOn = security == 'tls' || security == 'reality' || security == 'xtls';
    if (tlsOn) {
      proxy['tls'] = true;
      if (sni.isNotEmpty) {
        proxy['sni'] = sni;
        proxy['servername'] = sni;
      }
      if (alpn.isNotEmpty) {
        proxy['alpn'] = _list(alpn);
      }
      proxy['skip-cert-verify'] = _flag(insecure);
      if (fp.isNotEmpty && fp != 'unsafe') {
        proxy['client-fingerprint'] = fp;
      } else if (security == 'reality') {
        proxy['client-fingerprint'] = 'chrome';
      }
      if (type == 'vless' && flow.isNotEmpty && flow != 'none') {
        proxy['flow'] = flow;
      }
      if (security == 'reality' && pbk.isNotEmpty) {
        proxy['reality-opts'] = <String, dynamic>{
          'public-key': pbk,
          if (sid.isNotEmpty) 'short-id': sid,
        };
      }
    }

    if (network == 'ws') {
      proxy['network'] = 'ws';
      proxy['ws-opts'] = <String, dynamic>{
        'path': path.isEmpty ? '/' : path,
        'headers': <String, String>{'Host': host.isEmpty ? uri.host : host},
      };
    } else if (network == 'grpc') {
      proxy['network'] = 'grpc';
      proxy['grpc-opts'] = <String, dynamic>{
        'grpc-service-name': serviceName.isEmpty ? path : serviceName,
      };
    } else if (network == 'h2' || network == 'http') {
      proxy['network'] = 'h2';
      proxy['h2-opts'] = <String, dynamic>{
        'host': <String>[host.isEmpty ? uri.host : host],
        'path': path.isEmpty ? '/' : path,
      };
    } else if (network == 'httpupgrade') {
      proxy['network'] = 'httpupgrade';
      proxy['http-upgrade-opts'] = <String, dynamic>{
        'path': path.isEmpty ? '/' : path,
        'headers': <String, String>{'Host': host.isEmpty ? uri.host : host},
      };
    }
    return proxy;
  }

  // ---------------------------------------------------------------- ss

  static Map<String, dynamic>? _ss(String payload) {
    var raw = payload;
    String? label;
    final hashIndex = raw.indexOf('#');
    if (hashIndex >= 0) {
      label = _decodeComponent(raw.substring(hashIndex + 1)).trim();
      raw = raw.substring(0, hashIndex);
    }
    final queryIndex = raw.indexOf('?');
    var query = <String, String>{};
    if (queryIndex >= 0) {
      final q = Uri.tryParse('ss://x?${raw.substring(queryIndex + 1)}');
      if (q != null) {
        query = _query(q);
      }
      raw = raw.substring(0, queryIndex);
    }

    String method;
    String password;
    String host;
    int port;

    final atIndex = raw.lastIndexOf('@');
    if (atIndex >= 0) {
      // sip002：userinfo 可能是 base64 或明文 method:password
      final userInfo = raw.substring(0, atIndex);
      final slash = raw.substring(atIndex + 1);
      final parts = slash.split(':');
      if (parts.length < 2) {
        return null;
      }
      host = parts[0];
      port = _port(parts[1]);
      var decoded = _b64String(userInfo);
      if (decoded == null || !decoded.contains(':')) {
        decoded = _decodeComponent(userInfo);
      }
      final sep = decoded.indexOf(':');
      if (sep < 0) {
        return null;
      }
      method = decoded.substring(0, sep);
      password = decoded.substring(sep + 1);
    } else {
      // legacy：整体 base64 的 method:password@host:port
      final decoded = _b64String(raw);
      if (decoded == null) {
        return null;
      }
      final at = decoded.lastIndexOf('@');
      if (at < 0) {
        return null;
      }
      final cred = decoded.substring(0, at);
      final sep = cred.indexOf(':');
      if (sep < 0) {
        return null;
      }
      method = cred.substring(0, sep);
      password = cred.substring(sep + 1);
      final hostPort = decoded.substring(at + 1).split(':');
      if (hostPort.length < 2) {
        return null;
      }
      host = hostPort[0];
      port = _port(hostPort[1]);
    }

    if (host.isEmpty || port == 0 || method.isEmpty) {
      return null;
    }
    final proxy = <String, dynamic>{
      'name': label == null || label.isEmpty ? '$host:$port' : label,
      'type': 'ss',
      'server': host,
      'port': port,
      'cipher': method,
      'password': password,
      'udp': true,
    };

    final plugin = _q(query, 'plugin', '');
    if (plugin.isNotEmpty) {
      final segments = plugin.split(';');
      final name = segments.first;
      final opts = <String, String>{};
      for (final seg in segments.skip(1)) {
        final eq = seg.indexOf('=');
        if (eq > 0) {
          opts[seg.substring(0, eq)] = seg.substring(eq + 1);
        } else if (seg.isNotEmpty) {
          opts[seg] = 'true';
        }
      }
      if (name.contains('obfs')) {
        proxy['plugin'] = 'obfs';
        proxy['plugin-opts'] = <String, dynamic>{
          'mode': opts['obfs'] ?? 'http',
          if (opts['obfs-host'] != null) 'host': opts['obfs-host'],
        };
      } else if (name.contains('v2ray')) {
        proxy['plugin'] = 'v2ray-plugin';
        proxy['plugin-opts'] = <String, dynamic>{
          'mode': opts['mode'] ?? 'websocket',
          if (opts['host'] != null) 'host': opts['host'],
          if (opts['path'] != null) 'path': opts['path'],
          'tls': opts.containsKey('tls'),
        };
      }
    }
    return proxy;
  }

  // ------------------------------------------------------------ hysteria2

  static Map<String, dynamic>? _hysteria2(String payload) {
    final uri = Uri.tryParse('hy2://$payload');
    if (uri == null) {
      return null;
    }
    final port = _port(uri.hasPort ? uri.port.toString() : null);
    if (uri.host.isEmpty || port == 0) {
      return null;
    }
    final query = _query(uri);
    final password = _decodeComponent(uri.userInfo);
    final sn = _q(query, 'sni', _q(query, 'peer', ''));
    final insecure = _q(query, 'insecure', _q(query, 'allowInsecure', '0'));
    final obfs = _q(query, 'obfs', '');
    final obfsPassword = _q(query, 'obfs-password', _q(query, 'obfs_password', ''));
    final alpn = _q(query, 'alpn', '');
    final label = _decodeComponent(uri.fragment).trim();

    final proxy = <String, dynamic>{
      'name': label.isEmpty ? '${uri.host}:$port' : label,
      'type': 'hysteria2',
      'server': uri.host,
      'port': port,
      'password': password,
      'skip-cert-verify': _flag(insecure),
    };
    if (sn.isNotEmpty) {
      proxy['sni'] = sn;
    }
    if (alpn.isNotEmpty) {
      proxy['alpn'] = _list(alpn);
    }
    if (obfs.isNotEmpty) {
      proxy['obfs'] = obfs;
      if (obfsPassword.isNotEmpty) {
        proxy['obfs-password'] = obfsPassword;
      }
    }
    return proxy;
  }

  // ---------------------------------------------------------------- tuic

  static Map<String, dynamic>? _tuic(String payload) {
    final uri = Uri.tryParse('tuic://$payload');
    if (uri == null) {
      return null;
    }
    final port = _port(uri.hasPort ? uri.port.toString() : null);
    if (uri.host.isEmpty || port == 0) {
      return null;
    }
    final userInfo = _decodeComponent(uri.userInfo);
    final sep = userInfo.indexOf(':');
    if (sep <= 0) {
      return null;
    }
    final query = _query(uri);
    final label = _decodeComponent(uri.fragment).trim();
    final proxy = <String, dynamic>{
      'name': label.isEmpty ? '${uri.host}:$port' : label,
      'type': 'tuic',
      'server': uri.host,
      'port': port,
      'uuid': userInfo.substring(0, sep),
      'password': userInfo.substring(sep + 1),
      'udp-relay-mode': _q(query, 'udp_relay_mode', 'native'),
      'congestion-controller': _q(query, 'congestion_control', 'bbr'),
      'skip-cert-verify': _flag(_q(query, 'allow_insecure', '0')),
      'disable-sni': false,
    };
    final sni = _q(query, 'sni', '');
    if (sni.isNotEmpty) {
      proxy['sni'] = sni;
    }
    final alpn = _q(query, 'alpn', '');
    if (alpn.isNotEmpty) {
      proxy['alpn'] = _list(alpn);
    }
    return proxy;
  }
}
