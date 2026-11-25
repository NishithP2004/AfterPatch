// Ghidra headless postScript (Java; works without PyGhidra).
// Exports a relocation-stable per-function hash = SHA1 of the body's instruction-mnemonic
// sequence (operands/addresses excluded, so the hash is stable across layout changes). A
// function whose hash differs between two builds is a changed function -> silent-fix candidate.
//@category patch-intel
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.address.AddressSetView;
import java.io.FileWriter;
import java.security.MessageDigest;

public class FunctionHashExport extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String outpath = (args.length > 0) ? args[0] : "/tmp/funchash.json";
        FunctionManager fm = currentProgram.getFunctionManager();
        Listing listing = currentProgram.getListing();
        StringBuilder sb = new StringBuilder();
        sb.append("{");
        boolean first = true;
        int count = 0;
        FunctionIterator it = fm.getFunctions(true);
        while (it.hasNext()) {
            Function f = it.next();
            if (f.isExternal() || f.isThunk()) continue;
            AddressSetView body = f.getBody();
            StringBuilder mn = new StringBuilder();
            int n = 0;
            InstructionIterator ii = listing.getInstructions(body, true);
            while (ii.hasNext()) {
                Instruction ins = ii.next();
                mn.append(ins.getMnemonicString()).append("\n");
                n++;
            }
            String h = sha1(mn.toString());
            if (!first) sb.append(",");
            first = false;
            sb.append(jsonStr(f.getName())).append(":{")
              .append("\"hash\":").append(jsonStr(h)).append(",")
              .append("\"ninsn\":").append(n).append(",")
              .append("\"entry\":").append(jsonStr(f.getEntryPoint().toString())).append(",")
              .append("\"size\":").append(body.getNumAddresses())
              .append("}");
            count++;
        }
        sb.append("}");
        FileWriter w = new FileWriter(outpath);
        try { w.write(sb.toString()); } finally { w.close(); }
        println("[FunctionHashExport] wrote " + count + " functions to " + outpath);
    }

    private String sha1(String s) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-1");
        byte[] d = md.digest(s.getBytes("UTF-8"));
        StringBuilder sb = new StringBuilder();
        for (byte b : d) sb.append(String.format("%02x", b & 0xff));
        return sb.toString();
    }

    private String jsonStr(String s) {
        return "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"") + "\"";
    }
}
