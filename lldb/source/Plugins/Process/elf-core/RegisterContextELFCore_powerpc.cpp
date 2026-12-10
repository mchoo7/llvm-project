//===----------------------------------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#include "RegisterContextELFCore_powerpc.h"

#include "lldb/Target/Thread.h"
#include "lldb/Utility/ConstString.h"
#include "lldb/Utility/DataBufferHeap.h"
#include "lldb/Utility/RegisterValue.h"
#include "llvm/ADT/Twine.h"
#include <array>

#include <memory>

using namespace lldb_private;

RegisterContextELFCore_powerpc::RegisterContextELFCore_powerpc(
    Thread &thread, RegisterInfoInterface *register_info,
    const DataExtractor &gpregset, llvm::ArrayRef<CoreNote> notes)
    : RegisterContextCore_powerpc(thread, 0, register_info) {
  m_gpr_mask = getFreeBSDKernelGPRMask(notes);
  m_gpr_buffer = std::make_shared<DataBufferHeap>(gpregset.GetDataStart(),
                                                  gpregset.GetByteSize());
  m_gpr.SetData(m_gpr_buffer);
  m_gpr.SetByteOrder(gpregset.GetByteOrder());

  ArchSpec arch = register_info->GetTargetArchitecture();
  DataExtractor fpregset = getRegset(notes, arch.GetTriple(), FPR_Desc);
  m_fpr_buffer = std::make_shared<DataBufferHeap>(fpregset.GetDataStart(),
                                                  fpregset.GetByteSize());
  m_fpr.SetData(m_fpr_buffer);
  m_fpr.SetByteOrder(fpregset.GetByteOrder());

  DataExtractor vregset = getRegset(notes, arch.GetTriple(), PPC_VMX_Desc);
  m_vec_buffer = std::make_shared<DataBufferHeap>(vregset.GetDataStart(),
                                                  vregset.GetByteSize());
  m_vec.SetData(m_vec_buffer);
  m_vec.SetByteOrder(vregset.GetByteOrder());
  m_vsx = getRegset(notes, arch.GetTriple(), PPC_VSX_Desc);
}

RegisterContextELFCore_powerpc::~RegisterContextELFCore_powerpc() = default;

namespace {
struct VSXRegisters {
  std::array<RegisterInfo, 64> info{};
  std::array<uint32_t, 64> numbers{};
  RegisterSet set{"Vector Scalar Registers", "vsx", numbers.size(),
                  numbers.data()};

  VSXRegisters() {
    for (unsigned i = 0; i < info.size(); ++i) {
      numbers[i] = k_num_registers_powerpc + i;
      RegisterInfo &reg = info[i];
      reg.name =
          ConstString((llvm::Twine("vs") + llvm::Twine(i)).str()).GetCString();
      reg.byte_size = 16;
      reg.byte_offset = i * 16;
      reg.encoding = lldb::eEncodingVector;
      reg.format = lldb::eFormatVectorOfUInt8;
      std::fill(std::begin(reg.kinds), std::end(reg.kinds),
                LLDB_INVALID_REGNUM);
      reg.kinds[lldb::eRegisterKindLLDB] = numbers[i];
    }
  }
};
const VSXRegisters &GetVSXRegisters() {
  static const VSXRegisters regs;
  return regs;
}
} // namespace

size_t RegisterContextELFCore_powerpc::GetRegisterCount() {
  return k_num_registers_powerpc + (m_vsx.GetByteSize() >= 32 * 8 ? 64 : 0);
}

const RegisterInfo *
RegisterContextELFCore_powerpc::GetRegisterInfoAtIndex(size_t reg) {
  if (reg >= k_num_registers_powerpc && reg < GetRegisterCount())
    return &GetVSXRegisters().info[reg - k_num_registers_powerpc];
  return RegisterContextCore_powerpc::GetRegisterInfoAtIndex(reg);
}

size_t RegisterContextELFCore_powerpc::GetRegisterSetCount() {
  return RegisterContextCore_powerpc::GetRegisterSetCount() +
         (m_vsx.GetByteSize() >= 32 * 8);
}

const RegisterSet *RegisterContextELFCore_powerpc::GetRegisterSet(size_t set) {
  if (set == RegisterContextCore_powerpc::GetRegisterSetCount() &&
      set < GetRegisterSetCount())
    return &GetVSXRegisters().set;
  return RegisterContextCore_powerpc::GetRegisterSet(set);
}

bool RegisterContextELFCore_powerpc::ReadGPR() { return true; }

bool RegisterContextELFCore_powerpc::ReadFPR() { return true; }

bool RegisterContextELFCore_powerpc::ReadVMX() { return true; }

bool RegisterContextELFCore_powerpc::WriteGPR() {
  assert(0);
  return false;
}

bool RegisterContextELFCore_powerpc::WriteFPR() {
  assert(0);
  return false;
}

bool RegisterContextELFCore_powerpc::WriteVMX() {
  assert(0);
  return false;
}

bool RegisterContextELFCore_powerpc::ReadRegister(const RegisterInfo *reg_info,
                                                  RegisterValue &value) {
  lldb::offset_t offset = reg_info->byte_offset;
  unsigned number = reg_info->kinds[lldb::eRegisterKindLLDB];
  if (number >= k_num_registers_powerpc && number < GetRegisterCount()) {
    unsigned i = number - k_num_registers_powerpc;
    if (i >= 32)
      return value.SetValueFromData(*reg_info, m_vec, (i - 32) * 16, false)
          .Success();
    const uint8_t *fp = m_fpr.PeekData(i * 8, 8);
    const uint8_t *upper = m_vsx.PeekData(i * 8, 8);
    if (!fp || !upper)
      return false;
    uint8_t bytes[16];
    bool little = m_vsx.GetByteOrder() == lldb::eByteOrderLittle;
    memcpy(bytes, little ? upper : fp, 8);
    memcpy(bytes + 8, little ? fp : upper, 8);
    value.SetBytes(bytes, sizeof(bytes), m_vsx.GetByteOrder());
    return true;
  }
  if (IsFPR(number)) {
    // The register offsets count the registers of the sets before, but m_fpr
    // and m_vec only hold their own set.
    offset -= GetRegisterInfoAtIndex(fpr_f0_powerpc)->byte_offset;
    const lldb::offset_t fpr_offset = offset;
    uint64_t v = m_fpr.GetMaxU64(&offset, reg_info->byte_size);
    if (offset == fpr_offset + reg_info->byte_size) {
      value = v;
      return true;
    }
  } else if (IsVMX(reg_info->kinds[lldb::eRegisterKindLLDB])) {
    uint32_t v[4];
    offset -= GetRegisterInfoAtIndex(vmx_v0_powerpc)->byte_offset;
    const lldb::offset_t length =
        m_vec.CopyData(offset, reg_info->byte_size, &v);
    if (length == reg_info->byte_size) {
      value.SetBytes(v, reg_info->byte_size, m_vec.GetByteOrder());
      return true;
    }
  } else {
    unsigned word = GetRegisterInfoAtIndex(0)->byte_size;
    if (offset / word >= 64 ||
        (m_gpr_mask & (uint64_t{1} << (offset / word))) == 0)
      return false;
    uint64_t v = m_gpr.GetMaxU64(&offset, reg_info->byte_size);
    if (offset == reg_info->byte_offset + reg_info->byte_size) {
      if (reg_info->byte_size < sizeof(v))
        value = (uint32_t)v;
      else
        value = v;
      return true;
    }
  }
  return false;
}

bool RegisterContextELFCore_powerpc::ReadAllRegisterValues(
    lldb::WritableDataBufferSP &data_sp) {
  return false;
}

bool RegisterContextELFCore_powerpc::WriteRegister(const RegisterInfo *reg_info,
                                                   const RegisterValue &value) {
  return false;
}

bool RegisterContextELFCore_powerpc::WriteAllRegisterValues(
    const lldb::DataBufferSP &data_sp) {
  return false;
}

bool RegisterContextELFCore_powerpc::HardwareSingleStep(bool enable) {
  return false;
}
