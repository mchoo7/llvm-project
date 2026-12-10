//===----------------------------------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#include "RegisterContextELFCore_riscv64.h"

#include "lldb/Utility/DataBufferHeap.h"

using namespace lldb_private;

std::unique_ptr<RegisterContextELFCore_riscv64>
RegisterContextELFCore_riscv64::Create(Thread &thread, const ArchSpec &arch,
                                       const DataExtractor &gpregset,
                                       llvm::ArrayRef<CoreNote> notes) {
  Flags opt_regsets = RegisterInfo_riscv64::eRegsetMaskDefault;

  DataExtractor fpregset = getRegset(notes, arch.GetTriple(), FPR_Desc);
  if (fpregset.GetByteSize() >= sizeof(uint64_t)) {
    opt_regsets.Set(RegisterInfo_riscv64::eRegsetMaskFP);
  }

  return std::unique_ptr<RegisterContextELFCore_riscv64>(
      new RegisterContextELFCore_riscv64(
          thread, std::make_unique<RegisterInfo_riscv64>(arch, opt_regsets),
          gpregset, notes));
}

RegisterContextELFCore_riscv64::RegisterContextELFCore_riscv64(
    Thread &thread, std::unique_ptr<RegisterInfo_riscv64> register_info,
    const DataExtractor &gpregset, llvm::ArrayRef<CoreNote> notes)
    : RegisterContextCore_riscv64(thread, std::move(register_info)) {

  m_gpr_mask = getFreeBSDKernelGPRMask(notes);
  m_gpr.SetData(std::make_shared<DataBufferHeap>(gpregset.GetDataStart(),
                                                 gpregset.GetByteSize()));
  m_gpr.SetByteOrder(gpregset.GetByteOrder());

  if (m_register_info_up->IsFPPresent()) {
    ArchSpec arch = m_register_info_up->GetTargetArchitecture();
    m_fpr = getRegset(notes, arch.GetTriple(), FPR_Desc);
  }
}

RegisterContextELFCore_riscv64::~RegisterContextELFCore_riscv64() = default;

bool RegisterContextELFCore_riscv64::ReadGPR() { return true; }

bool RegisterContextELFCore_riscv64::ReadFPR() { return true; }

bool RegisterContextELFCore_riscv64::WriteGPR() {
  assert(false && "Writing registers is not allowed for core dumps");
  return false;
}

bool RegisterContextELFCore_riscv64::WriteFPR() {
  assert(false && "Writing registers is not allowed for core dumps");
  return false;
}

bool RegisterContextELFCore_riscv64::ReadRegister(const RegisterInfo *reg_info,
                                                  RegisterValue &value) {
  bool freebsd =
      m_register_info_up->GetTargetArchitecture().GetTriple().isOSFreeBSD();
  lldb::offset_t offset = reg_info->byte_offset;
  DataExtractor *data;
  if (IsGPR(reg_info->kinds[lldb::eRegisterKindLLDB])) {
    data = &m_gpr;
    unsigned slot = offset / 8;
    if (freebsd) {
      // LLDB orders registers as PC, x1..x31, x0. FreeBSD groups
      // temporaries, saved registers and arguments in separate arrays.
      static constexpr unsigned slots[] = {
          31, 0,  1,  2,  3,  4,  5,  6,  11, 12, 23, 24, 25, 26, 27, 28,
          29, 30, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 7,  8,  9,  10};
      if (slot == std::size(slots)) {
        value.SetUInt64(0); // Architectural x0.
        return true;
      }
      if (slot > std::size(slots))
        return false;
      slot = slots[slot];
      if ((m_gpr_mask & (uint64_t{1} << slot)) == 0)
        return false;
      offset = slot * 8;
    }
  } else if (IsFPR(reg_info->kinds[lldb::eRegisterKindLLDB])) {
    data = &m_fpr;
    offset -= GetGPRSize();
    if (freebsd)
      offset *= 2; // Each floating-point register occupies a 128-bit slot.
  } else {
    return false;
  }
  return value.SetValueFromData(*reg_info, *data, offset, false).Success();
}

bool RegisterContextELFCore_riscv64::WriteRegister(const RegisterInfo *reg_info,
                                                   const RegisterValue &value) {
  return false;
}
