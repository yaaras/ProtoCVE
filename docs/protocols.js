
const NETWORK_PROTOCOLS = new Set([
  // Application Layer 
  'HTTP', 'HTTPS', 'DNS', 'FTP', 'SFTP', 'SSH', 'SMTP', 'POP3', 'IMAP', 'LDAP',
  'SNMP', 'NTP', 'TELNET', 'RDP', 'VNC', 'SMB', 'CIFS', 'NFS', 'AFP', 'MYSQL',
  'POSTGRESQL', 'MSSQL', 'REDIS', 'MONGODB', 'MQTT', 'COAP', 'AMQP', 'XMPP',
  'SIP', 'H.323', 'RTP', 'RTSP', 'RTMP', 'WEBSOCKET', 'GRPC', 'SOAP', 'WEBDAV',
  'NNTP', 'IRC', 'TFTP', 'RADIUS', 'KERBEROS', 'NTLM', 'BGP', 'OSPF', 'RIP',
  'DHCP', 'DHCPV6', 'MDNS', 'TLS', 'SSL', 'DTLS', 'LLDP', 'SYSLOG', 'OAUTH',
  'SAML', 'OPENID', 'EAP',

  // Transport Layer 
  'TCP', 'UDP', 'SCTP', 'QUIC', 'DCCP',

  // Network Layer 
  'IP', 'IPV6', 'ICMP', 'ICMPV6', 'ARP', 'NDP', 'IGMP', 'MPLS',

  // Link Layer 
  'ETHERNET', 'WI-FI', 'WIFI', 'BLUETOOTH', 'ZIGBEE', 'Z-WAVE', 'NFC', 'LORA', '6LOWPAN', 'WIMAX',

  // Other 
  'MODBUS', 'OPC-UA', 'OPC UA', 'DNP3', 'BACNET', 'CAN', 'PROFINET', 'ETHERNET/IP',
  'IEC-104', 'IEC 60870-5-104', 'PPTP', 'L2TP', 'PPP', 'GRE', 'VXLAN', 'IKE', 'IPSEC', 'ISCSI', 'LTE',

  // Common aliases and variants
  'HTTP/2', 'HTTP2', 'HTTP/3', 'SSL/TLS', 'IMAPS', 'SMTPS', 'FTPS', 'POPS3',
  'IPV4', 'IKEV2', 'IKEV1', 'SMB2', 'STARTTLS', 'MPTCP', 'NETCONF', 'RESTCONF'
]);

function isValidatedProtocol(proto) {
  return NETWORK_PROTOCOLS.has(proto.toUpperCase());
}