import type { DnsttSettings } from "./types";
import { Input } from "./components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "./components/ui/select";

export const defaultDnsttSettings: DnsttSettings = {
 backendType:"socks",
 transport:"dnstt",
};

const recordTypes = ["txt", "cname", "a", "aaaa", "mx", "ns", "srv"];

export function DnsttFields({value,onChange}:{value:DnsttSettings;onChange:(value:DnsttSettings)=>void}) {
 const options={...defaultDnsttSettings,...value};
 const backendType = options.backendType === "ssh" ? "ssh" : "socks";
 const transport = options.transport === "vaydns" ? "vaydns" : options.transport === "slipstream" ? "slipstream" : "dnstt";
 const isNative = transport === "vaydns";
 const isSlipstream = transport === "slipstream";
 const setNumber = (key:"clientIdSize"|"maxQnameLen"|"idleTimeoutSeconds"|"keepaliveSeconds"|"keepAliveIntervalMs", raw:string) => {
  const parsed = raw === "" ? undefined : Number(raw);
  const value = parsed === undefined || Number.isNaN(parsed) ? undefined : Math.trunc(parsed);
  if (key === "clientIdSize") onChange({...options, clientIdSize:value});
  else if (key === "maxQnameLen") onChange({...options, maxQnameLen:value});
  else if (key === "idleTimeoutSeconds") onChange({...options, idleTimeoutSeconds:value});
  else if (key === "keepaliveSeconds") onChange({...options, keepaliveSeconds:value});
  else onChange({...options, keepAliveIntervalMs:value});
 };
 const setTransport = (next:string) => {
  // Switching back to DNSTT-compat clears the wire tuning: compat mode
  // rejects anything but txt records and an 8-byte client ID.
  // Switching to SlipStream clears the dnstt/vaydns wire tuning and the
  // server public key is not used there (certificate pinning instead).
  if (next === "vaydns") onChange({...options, transport:"vaydns", cert:undefined, authoritative:undefined, congestionControl:undefined, keepAliveIntervalMs:undefined});
  else if (next === "slipstream") onChange({...options, transport:"slipstream", dnsttCompat:undefined, recordType:undefined, clientIdSize:undefined, maxQnameLen:undefined, idleTimeoutSeconds:undefined, keepaliveSeconds:undefined});
  else onChange({...options, transport:"dnstt", dnsttCompat:undefined, recordType:undefined, clientIdSize:undefined, maxQnameLen:undefined, idleTimeoutSeconds:undefined, keepaliveSeconds:undefined, cert:undefined, authoritative:undefined, congestionControl:undefined, keepAliveIntervalMs:undefined});
 };
 return <section className="mt-6 space-y-4 border-t pt-5" aria-label="DNSTT settings">
  <h3 className="text-sm font-semibold">DNSTT settings</h3>
  <p className="text-xs leading-relaxed text-muted-foreground">DNSTT is slow; the first connection takes many seconds. The server must use the same mode as this profile — a mismatched mode fails silently. SlipStream runs the prebuilt slipstream-client (Windows x64 only) and has no server public key: the server is pinned with an optional certificate below.</p>
  <div className="grid gap-4 sm:grid-cols-2">
   <div className="space-y-2"><label htmlFor="dnstt-transport" className="text-sm">Transport</label>
    <Select value={transport} onValueChange={setTransport}><SelectTrigger id="dnstt-transport" aria-label="Transport" className="w-full"><SelectValue/></SelectTrigger><SelectContent>
      <SelectItem value="dnstt">DNSTT-compat</SelectItem>
      <SelectItem value="vaydns">VayDNS native</SelectItem>
      <SelectItem value="slipstream">SlipStream</SelectItem>
    </SelectContent></Select>
    <p className="text-xs text-muted-foreground">{isSlipstream ? "SlipStream over DNS (QUIC): needs a SlipStream server. No public key; pin the server certificate below, or leave it empty (unpinned connections allow MITM)." : isNative ? "VayDNS-native wire format: record type, client ID size, QNAME length, idle timeout and keep-alive are tunable below." : "Original DNSTT wire format: TXT records, 8-byte client ID, 253-byte QNAME. Use this for original DNSTT servers."}</p>
   </div>
   <div className="space-y-2"><label htmlFor="dnstt-backendType" className="text-sm">Backend type</label>
    <Select value={backendType} onValueChange={next=>onChange({...options,backendType:next})}><SelectTrigger id="dnstt-backendType" aria-label="Backend type" className="w-full"><SelectValue/></SelectTrigger><SelectContent>
      <SelectItem value="socks">SOCKS5 proxy</SelectItem>
      <SelectItem value="ssh">SSH server</SelectItem>
    </SelectContent></Select>
    <p className="text-xs text-muted-foreground">{backendType === "ssh" ? "The server forwards tunnel streams to its SSH server; the client opens an SSH session through the tunnel." : "The server forwards tunnel streams to its SOCKS5 proxy."}</p>
   </div>
   <div className="space-y-2"><label htmlFor="dnstt-backendUser" className="text-sm">{backendType === "ssh" ? "SSH username" : "SOCKS username (optional)"}</label>
    <Input id="dnstt-backendUser" value={options.backendUser || ""} onChange={e=>onChange({...options,backendUser:e.target.value})}/>
   </div>
   <div className="space-y-2"><label htmlFor="dnstt-backendPassword" className="text-sm">{backendType === "ssh" ? "SSH password" : "SOCKS password (optional)"}</label>
    <Input id="dnstt-backendPassword" type="password" value={options.backendPassword || ""} onChange={e=>onChange({...options,backendPassword:e.target.value})}/>
   </div>
   {backendType === "ssh" && <div className="space-y-2"><label htmlFor="dnstt-backendPk" className="text-sm">SSH private key (base64url PEM, optional)</label>
    <Input id="dnstt-backendPk" type="password" value={options.backendPk || ""} onChange={e=>onChange({...options,backendPk:e.target.value})}/>
    <p className="text-xs text-muted-foreground">Use a password or a private key. A profile with a private key exports as a base64 JSON dnst:// link.</p>
   </div>}
   {isNative && <>
   <div className="space-y-2"><label htmlFor="dnstt-recordType" className="text-sm">Record type</label>
    <Select value={options.recordType || "txt"} onValueChange={next=>onChange({...options,recordType:next === "txt" ? undefined : next})}><SelectTrigger id="dnstt-recordType" aria-label="Record type" className="w-full"><SelectValue/></SelectTrigger><SelectContent>
      {recordTypes.map(recordType=><SelectItem key={recordType} value={recordType}>{recordType.toUpperCase()}</SelectItem>)}
    </SelectContent></Select>
    <p className="text-xs text-muted-foreground">Default TXT. The server must accept the same record type.</p>
   </div>
   <div className="space-y-2"><label htmlFor="dnstt-clientIdSize" className="text-sm">Client ID size (bytes, optional)</label>
    <Input id="dnstt-clientIdSize" type="number" min={1} max={8} value={options.clientIdSize ?? ""} onChange={e=>setNumber("clientIdSize", e.target.value)}/>
    <p className="text-xs text-muted-foreground">1–8; empty means the native default (2).</p>
   </div>
   <div className="space-y-2"><label htmlFor="dnstt-maxQnameLen" className="text-sm">Max QNAME length (optional)</label>
    <Input id="dnstt-maxQnameLen" type="number" min={64} max={253} value={options.maxQnameLen ?? ""} onChange={e=>setNumber("maxQnameLen", e.target.value)}/>
    <p className="text-xs text-muted-foreground">64–253; empty means the native default (101).</p>
   </div>
   <div className="space-y-2"><label htmlFor="dnstt-idleTimeoutSeconds" className="text-sm">Idle timeout (seconds, optional)</label>
    <Input id="dnstt-idleTimeoutSeconds" type="number" min={10} max={300} value={options.idleTimeoutSeconds ?? ""} onChange={e=>setNumber("idleTimeoutSeconds", e.target.value)}/>
    <p className="text-xs text-muted-foreground">10–300; empty means the native default (10). Must be longer than keep-alive.</p>
   </div>
   <div className="space-y-2"><label htmlFor="dnstt-keepaliveSeconds" className="text-sm">Keep-alive (seconds, optional)</label>
    <Input id="dnstt-keepaliveSeconds" type="number" min={1} max={60} value={options.keepaliveSeconds ?? ""} onChange={e=>setNumber("keepaliveSeconds", e.target.value)}/>
    <p className="text-xs text-muted-foreground">1–60; empty means the native default (2).</p>
   </div>
   <div className="space-y-2"><label htmlFor="dnstt-dnsttCompat" className="text-sm">DNSTT-compat wire format</label>
    <div className="flex items-center gap-2 pt-2"><input id="dnstt-dnsttCompat" type="checkbox" checked={options.dnsttCompat || false} onChange={e=>onChange({...options,dnsttCompat:e.target.checked || undefined})} className="size-4 cursor-pointer accent-primary"/><span className="text-xs text-muted-foreground">Force the original DNSTT wire format inside VayDNS-native mode.</span></div>
   </div>
   </>}
   {isSlipstream && <>
   <div className="space-y-2"><label htmlFor="dnstt-cert" className="text-sm">Server certificate (base64url DER, optional)</label>
    <Input id="dnstt-cert" type="password" value={options.cert || ""} onChange={e=>onChange({...options,cert:e.target.value || undefined})}/>
    <p className="text-xs text-muted-foreground">Pins the SlipStream server leaf certificate. Empty means no pinning.</p>
   </div>
   <div className="space-y-2"><label htmlFor="dnstt-authoritative" className="text-sm">Authoritative DNS server (optional)</label>
    <Input id="dnstt-authoritative" value={options.authoritative || ""} onChange={e=>onChange({...options,authoritative:e.target.value || undefined})} placeholder="203.0.113.10:53"/>
    <p className="text-xs text-muted-foreground">IP or IP:port of an authoritative server to query directly. Empty means the profile resolvers are used.</p>
   </div>
   <div className="space-y-2"><label htmlFor="dnstt-congestionControl" className="text-sm">Congestion control</label>
    <Select value={options.congestionControl || "bbr"} onValueChange={next=>onChange({...options,congestionControl:next === "bbr" ? undefined : next})}><SelectTrigger id="dnstt-congestionControl" aria-label="Congestion control" className="w-full"><SelectValue/></SelectTrigger><SelectContent>
      <SelectItem value="bbr">BBR</SelectItem>
      <SelectItem value="dcubic">DCubic</SelectItem>
    </SelectContent></Select>
    <p className="text-xs text-muted-foreground">Default BBR.</p>
   </div>
   <div className="space-y-2"><label htmlFor="dnstt-keepAliveIntervalMs" className="text-sm">Keep-alive interval (ms, optional)</label>
    <Input id="dnstt-keepAliveIntervalMs" type="number" min={1} max={65535} value={options.keepAliveIntervalMs ?? ""} onChange={e=>setNumber("keepAliveIntervalMs", e.target.value)}/>
    <p className="text-xs text-muted-foreground">1–65535; empty means the default (400).</p>
   </div>
   </>}
  </div>
 </section>;
}
