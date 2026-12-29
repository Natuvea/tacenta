/**
 * Windows' TPM Base Services and Credential Manager, reached from Node
 * through one PowerShell process that loads a few lines of C#. Node has no
 * way to call either itself. Internal; not part of the package's surface.
 *
 * Every request and answer is one line on the helper's standard input and
 * output, so the PIN (inside a TPM command) never appears on a command line.
 * The helper runs while a call is in flight and is left idle, not holding
 * the process open, between calls.
 */

import { type ChildProcessWithoutNullStreams, spawn } from "node:child_process";

const SOURCE = String.raw`
using System;
using System.Runtime.InteropServices;
public static class TacentaWin {
  [StructLayout(LayoutKind.Sequential)] struct P { public uint v; public uint f; }
  [DllImport("tbs.dll")] static extern uint Tbsi_Context_Create(ref P p, out IntPtr c);
  [DllImport("tbs.dll")] static extern uint Tbsip_Submit_Command(IntPtr c, uint l, uint pr, byte[] cmd, uint n, byte[] res, ref uint rn);
  [DllImport("tbs.dll")] static extern uint Tbsip_Context_Close(IntPtr c);
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] struct C {
    public uint Flags; public uint Type; public string TargetName; public string Comment;
    public long LastWritten; public uint BlobSize; public IntPtr Blob; public uint Persist;
    public uint AttributeCount; public IntPtr Attributes; public string TargetAlias; public string UserName;
  }
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool CredReadW(string t, uint ty, uint f, out IntPtr c);
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool CredWriteW(ref C c, uint f);
  [DllImport("advapi32.dll")] static extern void CredFree(IntPtr c);
  static byte[] Hex(string s) {
    byte[] b = new byte[s.Length / 2];
    for (int i = 0; i < b.Length; i++) b[i] = Convert.ToByte(s.Substring(2 * i, 2), 16);
    return b;
  }
  static string ToHex(byte[] b) { return BitConverter.ToString(b).Replace("-", ""); }
  public static void Run() {
    IntPtr ctx = IntPtr.Zero;
    string line;
    var o = Console.Out;
    while ((line = Console.In.ReadLine()) != null) {
      string[] a = line.Split(' ');
      try {
        if (a[0] == "tpm") {
          if (ctx == IntPtr.Zero) {
            P p = new P(); p.v = 2; p.f = 4;
            uint r = Tbsi_Context_Create(ref p, out ctx);
            if (r != 0) { ctx = IntPtr.Zero; o.WriteLine("E " + r.ToString("x")); o.Flush(); continue; }
          }
          byte[] cmd = Hex(a[1]);
          byte[] res = new byte[4096];
          uint n = 4096;
          uint r2 = Tbsip_Submit_Command(ctx, 0, 200, cmd, (uint)cmd.Length, res, ref n);
          Array.Clear(cmd, 0, cmd.Length);
          if (r2 != 0) o.WriteLine("E " + r2.ToString("x"));
          else { byte[] b = new byte[n]; Array.Copy(res, b, n); o.WriteLine("R " + ToHex(b)); }
          Array.Clear(res, 0, res.Length);
        } else if (a[0] == "close") {
          if (ctx != IntPtr.Zero) Tbsip_Context_Close(ctx);
          ctx = IntPtr.Zero;
          o.WriteLine("K");
        } else if (a[0] == "read") {
          IntPtr c;
          if (!CredReadW(a[1], 1, 0, out c)) {
            int e = Marshal.GetLastWin32Error();
            o.WriteLine(e == 1168 ? "N" : "F " + e);
          } else {
            C cr = (C)Marshal.PtrToStructure(c, typeof(C));
            byte[] b = new byte[cr.BlobSize];
            if (cr.BlobSize > 0) Marshal.Copy(cr.Blob, b, 0, (int)cr.BlobSize);
            CredFree(c);
            o.WriteLine("V " + ToHex(b));
          }
        } else if (a[0] == "write") {
          byte[] b = Hex(a[2]);
          C cr = new C();
          cr.Type = 1; cr.TargetName = a[1]; cr.UserName = a[3]; cr.Persist = 2;
          cr.BlobSize = (uint)b.Length;
          cr.Blob = Marshal.AllocHGlobal(Math.Max(b.Length, 1));
          Marshal.Copy(b, 0, cr.Blob, b.Length);
          bool ok = CredWriteW(ref cr, 0);
          int e = Marshal.GetLastWin32Error();
          Marshal.FreeHGlobal(cr.Blob);
          o.WriteLine(ok ? "K" : "F " + e);
        } else {
          o.WriteLine("F unknown");
        }
      } catch (Exception ex) {
        o.WriteLine("F " + ex.GetType().Name);
      }
      o.Flush();
    }
    if (ctx != IntPtr.Zero) Tbsip_Context_Close(ctx);
  }
}
`;

const SCRIPT = `$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
${SOURCE}
'@
[TacentaWin]::Run()
`;

export class HelperError extends Error {
  constructor(
    public readonly kind: "tbs" | "credentials" | "helper",
    public readonly code: number,
    message: string,
  ) {
    super(message);
  }
}

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

/** One helper process; requests go one at a time. */
class Helper {
  private child: ChildProcessWithoutNullStreams | undefined;
  private buffered = "";
  private waiting: Array<(line: string) => void> = [];
  private queue: Promise<unknown> = Promise.resolve();

  private start(): ChildProcessWithoutNullStreams {
    if (this.child) return this.child;
    const encoded = Buffer.from(SCRIPT, "utf16le").toString("base64");
    const child = spawn(
      "powershell.exe",
      ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded],
      { stdio: ["pipe", "pipe", "pipe"], windowsHide: true },
    );
    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (d: string) => {
      this.buffered += d;
      let at: number;
      while ((at = this.buffered.indexOf("\n")) >= 0) {
        const line = this.buffered.slice(0, at).replace(/\r$/, "");
        this.buffered = this.buffered.slice(at + 1);
        this.waiting.shift()?.(line);
      }
    });
    const gone = () => {
      this.child = undefined;
      for (const w of this.waiting.splice(0)) w("F helperExited");
    };
    child.on("error", gone);
    child.on("close", gone);
    child.stderr.resume();
    this.child = child;
    return child;
  }

  private idle(c: ChildProcessWithoutNullStreams, busy: boolean) {
    for (const s of [c.stdin, c.stdout, c.stderr] as unknown as Array<{ ref?(): void; unref?(): void }>) {
      if (busy) s.ref?.();
      else s.unref?.();
    }
    if (busy) c.ref();
    else c.unref();
  }

  /** Send one line, get one line back. */
  ask(line: string): Promise<string> {
    const next = this.queue.then(
      () =>
        new Promise<string>((resolve) => {
          const c = this.start();
          this.idle(c, true);
          this.waiting.push((answer) => {
            if (this.child) this.idle(this.child, false);
            resolve(answer);
          });
          c.stdin.write(`${line}\n`);
        }),
    );
    this.queue = next.catch(() => {});
    return next;
  }
}

const helper = new Helper();

/** Send TPM commands in one TBS context; `steps` decides each next one. */
export async function tpmSession<T>(steps: (submit: (command: Uint8Array) => Promise<Uint8Array>) => Promise<T>): Promise<T> {
  const submit = async (command: Uint8Array): Promise<Uint8Array> => {
    const a = await helper.ask(`tpm ${hex(command)}`);
    if (a.startsWith("R ")) return Uint8Array.from(Buffer.from(a.slice(2), "hex"));
    if (a.startsWith("E ")) {
      const code = parseInt(a.slice(2), 16);
      throw new HelperError("tbs", code, `TPM Base Services refused: 0x${code.toString(16)}`);
    }
    throw new HelperError("helper", 0, `the Windows helper failed: ${a}`);
  };
  try {
    return await steps(submit);
  } finally {
    await helper.ask("close");
  }
}

/** `F` and Windows' own error number is a refusal; anything else is the helper failing. */
function refused(what: string, answer: string): HelperError {
  const code = /^F (\d+)$/.exec(answer)?.[1];
  if (code === undefined) return new HelperError("helper", 0, `the Windows helper failed: ${answer}`);
  return new HelperError("credentials", Number(code), `Credential Manager refused a ${what}: ${code}`);
}

const target = (service: string, account: string) => `tacenta/${service}/${account}`;

/** A generic credential's text, or undefined if there is none. */
export async function credentialRead(service: string, account: string): Promise<string | undefined> {
  const a = await helper.ask(`read ${target(service, account)}`);
  if (a === "N") return undefined;
  if (a.startsWith("V ")) return Buffer.from(a.slice(2), "hex").toString("utf8");
  throw refused("read", a);
}

/** Write a generic credential, kept on this machine only. */
export async function credentialWrite(service: string, account: string, value: string): Promise<void> {
  const a = await helper.ask(`write ${target(service, account)} ${hex(Buffer.from(value, "utf8"))} ${account}`);
  if (a !== "K") throw refused("write", a);
}
