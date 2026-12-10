//===----------------------------------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#include "RegisterContextELFCore_x86.h"
#include "lldb/Target/Thread.h"
#include "lldb/Utility/DataExtractor.h"
#include "lldb/Utility/RegisterValue.h"

using namespace lldb_private;

RegisterContextELFCore_x86::RegisterContextELFCore_x86(
    Thread &thread, RegisterInfoInterface *register_info,
    const DataExtractor &gpregset, llvm::ArrayRef<CoreNote> notes)
    : RegisterContextCore_x86(thread, 0, register_info) {
  size_t size, len;

  size = GetGPRSize();
  m_gpregset.reset(new uint8_t[size]);
  len =
      gpregset.ExtractBytes(0, size, lldb::eByteOrderLittle, m_gpregset.get());
  if (len != size)
    m_gpregset.reset();

  DataExtractor fpregset = getRegset(
      notes, register_info->GetTargetArchitecture().GetTriple(), FPR_Desc);
  size = sizeof(FXSAVE);
  m_fpregset.reset(new uint8_t[size]);
  len =
      fpregset.ExtractBytes(0, size, lldb::eByteOrderLittle, m_fpregset.get());
  if (len != size)
    m_fpregset.reset();

  for (const auto &note : notes) {
    if (note.info.n_type != llvm::ELF::NT_FREEBSD_KERNEL_PCB ||
        note.info.n_name != "FreeBSD" ||
        note.data.GetByteSize() < sizeof(FreeBSDKernel::PCB))
      continue;
    lldb::offset_t off = offsetof(FreeBSDKernel::PCB, source);
    m_pcb_source = note.data.GetU32(&off);
    m_fpr_type = eFXSAVE;
    // FreeBSD writes the standard, uncompacted XSAVE image. The legacy FPU
    // area and the YMM high halves have fixed offsets on amd64.
    for (const auto &xstate : notes) {
      if (xstate.info.n_type != llvm::ELF::NT_X86_XSTATE ||
          xstate.info.n_name != "FreeBSD")
        continue;
      lldb::offset_t hdr = offsetof(XSAVE, header);
      uint64_t present = xstate.data.GetU64(&hdr);
      uint64_t format = xstate.data.GetU64(&hdr);
      constexpr size_t end = offsetof(XSAVE, ymmh) + sizeof(XSAVE::ymmh);
      if ((present & uint64_t(XSAVE_HDR::XFeature::YMM)) && format == 0 &&
          xstate.data.ExtractBytes(0, end, lldb::eByteOrderLittle, &m_fpr) ==
              end)
        m_fpr_type = eXSAVE;
      break;
    }
    off = offsetof(FreeBSDKernel::PCB, valid);
    uint64_t valid = note.data.GetU64(&off);
    if (valid) {
      m_control = std::make_unique<ControlRegisters>();
      m_control->valid = valid;
      constexpr const char *names[] = {
          "cr0",       "cr2",       "cr3",       "cr4",          "dr0",
          "dr1",       "dr2",       "dr3",       "dr6",          "dr7",
          "fsbase",    "gsbase",    "kgsbase",   "efer",         "star",
          "lstar",     "cstar",     "sfmask",    "gdtbase",      "gdtlimit",
          "ldt",       "tr",        "idtbase",   "idtlimit",     "fred_rsp0",
          "fred_rsp1", "fred_rsp2", "fred_rsp3", "fred_stklvls", "fred_config"};
      static_assert(std::size(names) == NumControlRegs);
      m_control->indices[NumControlRegs] = LLDB_INVALID_REGNUM;
      uint32_t base = RegisterContextCore_x86::GetRegisterCount();
      for (unsigned i = 0; i < NumControlRegs; ++i) {
        auto &r = m_control->info[i];
        r.name = names[i];
        r.byte_size = 8;
        r.encoding = lldb::eEncodingUint;
        r.format = lldb::eFormatHex;
        std::fill(std::begin(r.kinds), std::end(r.kinds), LLDB_INVALID_REGNUM);
        m_control->indices[i] = r.kinds[lldb::eRegisterKindLLDB] = base + i;
        m_control->values[i] = note.data.GetU64(&off);
      }
    }
    break;
  }
}

size_t RegisterContextELFCore_x86::GetRegisterCount() {
  return RegisterContextCore_x86::GetRegisterCount() +
         (m_control ? NumControlRegs : 0);
}

size_t RegisterContextELFCore_x86::GetRegisterSetCount() {
  return RegisterContextCore_x86::GetRegisterSetCount() +
         (m_control != nullptr);
}

const RegisterSet *RegisterContextELFCore_x86::GetRegisterSet(size_t set) {
  if (m_control && set == RegisterContextCore_x86::GetRegisterSetCount())
    return &m_control->set;
  return RegisterContextCore_x86::GetRegisterSet(set);
}

const RegisterInfo *
RegisterContextELFCore_x86::GetRegisterInfoAtIndex(size_t reg) {
  if (m_control && reg >= m_control->indices[0] &&
      reg <= m_control->indices[NumControlRegs - 1])
    return &m_control->info[reg - m_control->indices[0]];
  return RegisterContextCore_x86::GetRegisterInfoAtIndex(reg);
}

bool RegisterContextELFCore_x86::ReadGPR() { return m_gpregset != nullptr; }

bool RegisterContextELFCore_x86::ReadFPR() { return m_fpregset != nullptr; }

bool RegisterContextELFCore_x86::WriteGPR() {
  assert(0);
  return false;
}

bool RegisterContextELFCore_x86::WriteFPR() {
  assert(0);
  return false;
}

bool RegisterContextELFCore_x86::ReadRegister(const RegisterInfo *reg_info,
                                              RegisterValue &value) {
  if (m_pcb_source) {
    uint32_t reg = reg_info->kinds[lldb::eRegisterKindLLDB];
    if (m_control && reg >= m_control->indices[0] &&
        reg <= m_control->indices[NumControlRegs - 1]) {
      unsigned index = reg - m_control->indices[0];
      if (!(m_control->valid & (uint64_t(1) << index)))
        return false;
      value.SetUInt64(m_control->values[index]);
      return true;
    }
    if (m_fpr_type == eXSAVE && IsAVX(reg)) {
      if (!CopyXSTATEtoYMM(reg, lldb::eByteOrderLittle))
        return false;
      const auto &ymm = m_ymm_set.ymm[reg - GetRegInfo().first_ymm];
      value.SetBytes(ymm.bytes, sizeof(ymm.bytes), lldb::eByteOrderLittle);
      return true;
    }
    if (reg_info->byte_offset < GetGPRSize()) {
      if (reg_info->value_regs)
        reg = reg_info->value_regs[0];
      if (*m_pcb_source == FreeBSDKernel::None ||
          (reg != lldb_rip_x86_64 && reg != lldb_rsp_x86_64 &&
           reg != lldb_rbp_x86_64 && reg != lldb_rbx_x86_64 &&
           reg != lldb_r12_x86_64 && reg != lldb_r13_x86_64 &&
           reg != lldb_r14_x86_64 && reg != lldb_r15_x86_64))
        return false;
    }
  }
  const uint8_t *src;
  size_t offset;
  const size_t fxsave_offset = reg_info->byte_offset - GetFXSAVEOffset();
  // make the offset relative to the beginning of the FXSAVE structure because
  // this is the data that we have (not the entire UserArea)

  if (m_gpregset && reg_info->byte_offset < GetGPRSize()) {
    src = m_gpregset.get();
    offset = reg_info->byte_offset;
  } else if (m_fpregset && fxsave_offset < sizeof(FXSAVE)) {
    src = m_fpregset.get();
    offset = fxsave_offset;
  } else {
    return false;
  }

  Status error;
  value.SetFromMemoryData(*reg_info, src + offset, reg_info->byte_size,
                          lldb::eByteOrderLittle, error);

  return error.Success();
}

bool RegisterContextELFCore_x86::ReadAllRegisterValues(
    lldb::WritableDataBufferSP &data_sp) {
  return false;
}

bool RegisterContextELFCore_x86::WriteRegister(const RegisterInfo *reg_info,
                                               const RegisterValue &value) {
  return false;
}

bool RegisterContextELFCore_x86::WriteAllRegisterValues(
    const lldb::DataBufferSP &data_sp) {
  return false;
}

bool RegisterContextELFCore_x86::HardwareSingleStep(bool enable) {
  return false;
}
