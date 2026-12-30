// proxyctl.exe: runs the Python code in ..\lib with the Python in ..\python. The install script
// compiles it with the compiler that is part of Windows. A .cmd file would not do: cmd reads the
// "&" and "%" in a connection link as its own.
using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;

static class Launcher {
    // The command line after the program's name, exactly as it was typed.
    static string Rest(string line) {
        int i = 0;
        bool quoted = false;
        while (i < line.Length && (quoted || (line[i] != ' ' && line[i] != '\t'))) {
            if (line[i] == '"') quoted = !quoted;
            i++;
        }
        return line.Substring(i).TrimStart();
    }

    static int Main() {
        string here = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location);
        string python = Path.Combine(Path.GetDirectoryName(here), "python", "python.exe");
        Console.CancelKeyPress += (s, e) => { e.Cancel = true; };     // Ctrl+C is for proxyctl
        var start = new ProcessStartInfo(python,
            "-X utf8 -m proxyctl " + Rest(Environment.CommandLine)) { UseShellExecute = false };
        try {
            using (var p = Process.Start(start)) {
                p.WaitForExit();
                return p.ExitCode;
            }
        } catch (Exception e) {
            Console.Error.WriteLine("proxyctl: " + python + " does not start: " + e.Message);
            return 1;
        }
    }
}
