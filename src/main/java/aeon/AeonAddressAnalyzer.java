/*
 * Derived from ghidra-plugin-aeon/src/main/java/aeon/AeonAddressAnalyzer.java
 * (Copyright the ghidra-plugin-aeon authors, Apache License 2.0,
 * http://www.apache.org/licenses/LICENSE-2.0). See NOTICE-plugin-derived.md.
 * Changes: the completing instruction is matched by the fork's width-specific
 * mnemonics (bt/bn/bg.addi and .ori), and the two-operand short form
 * (bt.addi rD,imm, base is rD itself) is accepted.
 */
package aeon;

import java.math.BigInteger;
import java.util.regex.Pattern;

import ghidra.app.plugin.core.analysis.ConstantPropagationAnalyzer;
import ghidra.app.plugin.core.analysis.ConstantPropagationContextEvaluator;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.util.SymbolicPropogator;
import ghidra.program.util.VarnodeContext;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Constant propagation for AEON, plus a reference on every completed
 * {@code movhi} + {@code addi}/{@code ori} address.
 * <p>
 * The stock propagator already puts references on loads and stores through such
 * a base. What it doesn't reference is the address itself, when the code passes
 * it on rather than using it in place: a struct pointer handed to a callee, or
 * a string handed to a print routine. This analyzer records a DATA reference on
 * the instruction that completes the address, as MIPS does for
 * {@code lui} + {@code addiu}.
 * <p>
 * An address completed from {@code r0} is a plain constant, not a movhi pair, so
 * it is skipped. So are values under 64 KiB and values outside the program's
 * memory, which cannot be told apart from ordinary numbers.
 */
public class AeonAddressAnalyzer extends ConstantPropagationAnalyzer {

	private static final String PROCESSOR_NAME = "AEON";

	/**
	 * Mnemonics that complete a movhi pair: the fork's bt/bn/bg forms, and the plain
	 * b.addi/b.ori the plugin prints. A trailing _N marks an alternate encoding.
	 */
	private static final Pattern COMPLETERS = Pattern.compile("b[tng]?\\.(addi|ori)(_\\d+)?");

	/** Below this a value is as likely a count or a mask as an address. */
	private static final long MIN_ADDRESS = 0x10000;

	public AeonAddressAnalyzer() {
		super(PROCESSOR_NAME);
	}

	@Override
	public AddressSetView flowConstants(Program program, Address flowStart, AddressSetView flowSet,
			SymbolicPropogator symEval, TaskMonitor monitor) throws CancelledException {

		var eval = new ConstantPropagationContextEvaluator(monitor) {
			@Override
			public boolean evaluateContext(VarnodeContext context, Instruction instr) {
				markupAddress(program, context, instr);
				return false;
			}
		};
		eval.setTrustWritableMemory(trustWriteMemOption)
				.setMinSpeculativeOffset(minSpeculativeRefAddress)
				.setMaxSpeculativeOffset(maxSpeculativeRefAddress)
				.setMinStoreLoadOffset(minStoreLoadRefAddress)
				.setCreateComplexDataFromPointers(createComplexDataFromPointers);

		return symEval.flowConstants(flowStart, flowSet, eval, true, monitor);
	}

	private static void markupAddress(Program program, VarnodeContext context, Instruction instr) {
		if (!COMPLETERS.matcher(instr.getMnemonicString()).matches()) {
			return;
		}
		// three operands: rD, rA, imm (base is rA); two: rD, imm (base is rD itself)
		if (instr.getNumOperands() < 2) {
			return;
		}
		if (instr.getNumOperands() >= 3 && isZeroRegister(instr.getOpObjects(1))) {
			return;
		}
		Register dest = instr.getRegister(0);
		if (dest == null || instr.getOperandReferences(0).length > 0) {
			return;
		}
		BigInteger value = context.getValue(dest, false);
		if (value == null) {
			return;
		}
		long offset = value.longValue() & 0xffffffffL;
		if (offset < MIN_ADDRESS) {
			return;
		}
		Address target;
		try {
			target = program.getLanguage().getDefaultDataSpace().getAddress(offset);
		}
		catch (AddressOutOfBoundsException e) {
			return;
		}
		if (!program.getMemory().contains(target)) {
			return;
		}
		instr.addOperandReference(0, target, RefType.DATA, SourceType.ANALYSIS);
	}

	/** r0 reaches the operand either as the register or, through a read subtable, as 0. */
	private static boolean isZeroRegister(Object[] objects) {
		if (objects.length != 1) {
			return false;
		}
		return switch (objects[0]) {
			case Register r -> r.getName().equals("r0");
			case Scalar s -> s.getValue() == 0;
			default -> false;
		};
	}
}
