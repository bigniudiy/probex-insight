// SPDX-License-Identifier: BSD-3-Clause
import { sourcePlan } from '../nativeDebug';
import { instructionAt, instructionIndexAt } from '../instructionIndex';
import { ParsedElfImage } from '../../types/debugger';
import type { StepResult } from '../probeTypes';
import type { ProbeXSessionClient } from '../probexClient';

type StepTarget = Pick<ProbeXSessionClient, 'step' | 'runToTemporaryBreakpoint'>;

/**
 * Hardware Source-Level Step Over (F10):
 *  - If current PC is a call instruction (BL/BLX/JAL/JALR), sets a temporary HW breakpoint at PC + size,
 *    resumes, waits for halt, and clears the temp BP.
 *  - Otherwise single-steps until exiting the current DWARF sourceFile:sourceLine (capped at 12 steps).
 */
export async function stepSourceOver(
  client: StepTarget, cancelled: () => boolean,
  elf: ParsedElfImage,
  currentPc: number,
  native = false,
  into = false
): Promise<StepResult> {
  const check = () => { if (cancelled()) throw Error('Source step cancelled'); };
  const cleanPc = (currentPc & ~1) >>> 0;
  const imageId = elf.nativeImageId ?? elf.wasmImageId;
  const instIdx = instructionIndexAt(elf.instructions, cleanPc);
  const curInst = instIdx >= 0 ? elf.instructions[instIdx] : undefined;

  const isCall = (inst: typeof curInst) => {
    if (!inst) return false;
    const m = inst.mnemonic.toUpperCase();
    if (['BL','BLX','C.JAL','C.JALR','CALL'].includes(m)) return true;
    if (m !== 'JAL' && m !== 'JALR') return false;
    // RISC-V JAL/JALR with rd=x0 are jumps or returns, not calls.
    const rd = inst.operands.split(',')[0]!.trim().toLowerCase();
    return !inst.operands.includes(',') || ['ra','x1','t0','x5'].includes(rd);
  };

  const startFile = curInst?.sourceFile;
  const startLine = curInst?.sourceLine;
  // Still on the starting source line. Used after overstepping a call or
  // taking a branch inside a condition/compound expression: execution resumes
  // later on the same line, so one Step Over must keep going.
  const isOnStartLine = (pc: number) => {
    if (!startFile || !startLine) return false;
    const at = pc & ~1;
    const inst = instructionAt(elf.instructions, at);
    // A source line may contain several DWARF statements (e.g. the call and
    // the branch of `if (foo())`). Staying on the line is what matters; stop
    // only when execution reaches a different line/file.
    return !!inst && inst.sourceFile === startFile && inst.sourceLine === startLine;
  };

  if (imageId) {
    // Compatibility transports execute the same Rust plan one command at a time.
    const hasLine = !!startFile && !!startLine;
    let pc = cleanPc;
    for (let round = 0; round < 24; round++) {
      const plan = await sourcePlan(imageId, pc);
      check();
      let stepped = false;
      let mismatched = false;
      for (const expected of plan.line) {
        if (pc !== expected) { mismatched = true; break; }
        const result = await client.step();
        check();
        if (result.pc === undefined) return result;
        pc = result.pc;
        stepped = true;
        if (hasLine && !isOnStartLine(pc)) return { pc };
      }
      if (plan.call?.[0] === pc) {
        if (into) return client.step();
        const result = await client.runToTemporaryBreakpoint(plan.call[1], 99, native);
        check();
        if (result.pc === undefined) return result;
        pc = result.pc;
        if (!hasLine || !isOnStartLine(pc)) return result;
        continue;
      }
      if (!hasLine) return { pc };
      if (!mismatched && !stepped) return { pc };
      // Branchy condition code can jump within the same source line (e.g.
      // `if (cond) call();` with a short body, short-circuit operators, or a
      // call earlier in the line). Only finish once execution really leaves
      // the starting line or reaches a new DWARF statement.
      if (!isOnStartLine(pc)) return { pc };
    }
    return { pc };
  }

  // No native image: step or overstep instruction by instruction, but stay on
  // the starting source line until its statement really completes.
  let pc = cleanPc;
  let lastResult: StepResult = { pc };
  for (let stepNum = 0; stepNum < 12; stepNum++) {
    const at = instructionAt(elf.instructions, pc & ~1);
    if (!curInst || !at) {
      const res = await client.step();
      check();
      return res;
    }
    if (isCall(at)) {
      if (into) {
        const res = await client.step();
        check();
        return res;
      }
      const target = (at.address + at.size) >>> 0;
      const res = await client.runToTemporaryBreakpoint(target, 99, native);
      check();
      if (res.pc === undefined) return res;
      pc = res.pc;
      lastResult = res;
      if (!isOnStartLine(pc)) return res;
      continue;
    }
    if (!startFile || !startLine) {
      const res = await client.step();
      check();
      return res;
    }
    const res = await client.step();
    check();
    if (res.pc === undefined) return res;
    pc = res.pc;
    lastResult = res;
    if (!isOnStartLine(pc)) return res;
  }
  return lastResult;
}

/**
 * Hardware Step Out (Shift+F11):
 * Sets a temporary HW breakpoint at the caller return address (LR / ra), resumes, and waits for halt.
 */
export async function stepSourceOut(client: StepTarget, cancelled: () => boolean, returnAddr: number, native = false, elf?: ParsedElfImage, pc?: number): Promise<StepResult> {
  if (elf?.header.architecture === 'ARM_CORTEX_M') {
    const lr = returnAddr >>> 0;
    if (lr >= 0xff000000 || lr === 0xfefefefd || lr === 0xfefefffd)
      throw Error('No reliable caller address for Cortex-M exception or function return');
  }
  const imageId = elf?.nativeImageId ?? elf?.wasmImageId;
  if (imageId && pc !== undefined) {
    const target = (await sourcePlan(imageId, pc, returnAddr)).out;
    if (cancelled()) throw Error('Source step cancelled');
    if (target === null || target === pc) throw Error('No reliable caller address');
    return client.runToTemporaryBreakpoint(target, 98, native);
  }
  const targetAddr = (returnAddr & ~1) >>> 0;
  if (targetAddr === 0 || targetAddr === 0xfffffffe || targetAddr === pc) {
    throw Error('No reliable caller address');
  }
  return client.runToTemporaryBreakpoint(targetAddr, 98, native);
}
