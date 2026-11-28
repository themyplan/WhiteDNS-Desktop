import type { DnsttSettings } from "./types";
import { Input } from "./components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "./components/ui/select";

export const defaultDnsttSettings: DnsttSettings = {
 backendType:"socks",
};

export function DnsttFields({value,onChange}:{value:DnsttSettings;onChange:(value:DnsttSettings)=>void}) {
 const options={...defaultDnsttSettings,...value};
 const backendType = options.backendType === "ssh" ? "ssh" : "socks";
 return <section className="mt-6 space-y-4 border-t pt-5" aria-label="DNSTT settings">
  <h3 className="text-sm font-semibold">DNSTT settings</h3>
  <p className="text-xs leading-relaxed text-muted-foreground">DNSTT is slow; the first connection takes many seconds. Encryption is fixed by the DNSTT wire format. VayDNS and SlipStream are not available in this build.</p>
  <div className="grid gap-4 sm:grid-cols-2">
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
  </div>
 </section>;
}
