// Post-script for a -noanalysis import: disassemble and decompile only the
// functions reachable from given entry points, to a bounded call depth.
// Args: <out_dir> <max_depth> <hex_addr> [<hex_addr> ...]
// Writes <out_dir>/<addr>.c per function and <out_dir>/index.txt
// (address, depth, caller, direct call count, decompile status).
// Usage: analyzeHeadless <proj_dir> <proj> -import <bin> -noanalysis
//   -scriptPath tools/ghidra -postScript DecompFrom.java <out_dir> <depth> <addr>...
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;

import java.io.File;
import java.io.PrintWriter;
import java.util.ArrayDeque;
import java.util.HashSet;
import java.util.Iterator;

public class DecompFrom extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        File outDir = new File(args[0]);
        outDir.mkdirs();
        int maxDepth = Integer.parseInt(args[1]);

        ArrayDeque<Object[]> queue = new ArrayDeque<>();
        for (int i = 2; i < args.length; i++) {
            Address a = toAddr(Long.parseUnsignedLong(args[i].replace("0x", ""), 16));
            queue.add(new Object[] {a, 0, "entry"});
        }

        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);
        PrintWriter index = new PrintWriter(new File(outDir, "index.txt"));
        HashSet<Address> seen = new HashSet<>();

        while (!queue.isEmpty() && !monitor.isCancelled()) {
            Object[] item = queue.poll();
            Address addr = (Address) item[0];
            int depth = (Integer) item[1];
            String caller = (String) item[2];
            if (seen.contains(addr)) {
                continue;
            }
            seen.add(addr);
            if (currentProgram.getMemory().getBlock(addr) == null) {
                index.println(addr + " depth=" + depth + " from=" + caller + " outside image");
                continue;
            }

            new DisassembleCommand(addr, null, true).applyTo(currentProgram, monitor);
            Function f = getFunctionAt(addr);
            if (f == null) {
                new CreateFunctionCmd(addr).applyTo(currentProgram, monitor);
                f = getFunctionAt(addr);
            }
            if (f == null) {
                index.println(addr + " depth=" + depth + " from=" + caller + " no function");
                continue;
            }

            // Decompile, then take callees from the decompiler's CALL ops: with
            // -noanalysis the function body is only its entry instruction, but
            // the decompiler follows the code itself.
            DecompileResults res = decomp.decompileFunction(f, 120, monitor);
            int ncalls = 0;
            if (res != null && res.decompileCompleted() && res.getHighFunction() != null) {
                Iterator<PcodeOpAST> ops = res.getHighFunction().getPcodeOps();
                while (ops.hasNext()) {
                    PcodeOpAST op = ops.next();
                    if (op.getOpcode() != PcodeOp.CALL) {
                        continue;
                    }
                    Varnode target = op.getInput(0);
                    if (target == null || !target.isAddress()) {
                        continue;
                    }
                    ncalls++;
                    if (depth < maxDepth) {
                        queue.add(new Object[] {target.getAddress(), depth + 1, addr.toString()});
                    }
                }
            }
            String status = "ok";
            if (res == null || !res.decompileCompleted()) {
                status = "failed";
                if (res != null) {
                    status = "failed: " + res.getErrorMessage().trim().replace('\n', ' ');
                }
            } else {
                PrintWriter w = new PrintWriter(new File(outDir, addr.toString() + ".c"));
                w.println("/* " + f.getName() + " @ " + addr + "  depth " + depth + "  from " + caller + "  " + ncalls + " direct calls */");
                w.print(res.getDecompiledFunction().getC());
                w.close();
            }
            index.println(addr + " depth=" + depth + " from=" + caller + " calls=" + ncalls + " " + status);
            index.flush();
        }
        index.close();
        decomp.dispose();
        println("DecompFrom: " + seen.size() + " addresses visited");
    }
}
