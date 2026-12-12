// Pre-script for headless import: turn off Decompiler Parameter ID, which
// decompiles every function and exhausted memory on vgk's 62 MB .grfn1.
import ghidra.app.script.GhidraScript;

public class DisableParamId extends GhidraScript {
    @Override
    public void run() throws Exception {
        setAnalysisOption(currentProgram, "Decompiler Parameter ID", "false");
        println("Decompiler Parameter ID disabled");
    }
}
