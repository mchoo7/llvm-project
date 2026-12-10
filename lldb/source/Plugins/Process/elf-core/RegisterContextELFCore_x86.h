//===----------------------------------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#ifndef LLDB_SOURCE_PLUGINS_PROCESS_ELF_CORE_REGISTERCONTEXTELFCORE_X86_H
#define LLDB_SOURCE_PLUGINS_PROCESS_ELF_CORE_REGISTERCONTEXTELFCORE_X86_H

#include "Plugins/Process/elf-core/RegisterUtilities.h"
#include "Plugins/Register/Core/RegisterContextCore_x86.h"

class RegisterContextELFCore_x86 : public RegisterContextCore_x86 {
public:
  RegisterContextELFCore_x86(lldb_private::Thread &thread,
                             lldb_private::RegisterInfoInterface *register_info,
                             const lldb_private::DataExtractor &gpregset,
                             llvm::ArrayRef<lldb_private::CoreNote> notes);

  size_t GetRegisterCount() override;
  size_t GetRegisterSetCount() override;
  const lldb_private::RegisterSet *GetRegisterSet(size_t set) override;
  const lldb_private::RegisterInfo *GetRegisterInfoAtIndex(size_t reg) override;

  bool ReadRegister(const lldb_private::RegisterInfo *reg_info,
                    lldb_private::RegisterValue &value) override;

  bool WriteRegister(const lldb_private::RegisterInfo *reg_info,
                     const lldb_private::RegisterValue &value) override;

  bool ReadAllRegisterValues(lldb::WritableDataBufferSP &data_sp) override;

  bool WriteAllRegisterValues(const lldb::DataBufferSP &data_sp) override;

  bool HardwareSingleStep(bool enable) override;

protected:
  bool ReadGPR() override;

  bool ReadFPR() override;

  bool WriteGPR() override;

  bool WriteFPR() override;

private:
  std::optional<uint32_t> m_pcb_source;
  static constexpr unsigned NumControlRegs =
      std::extent_v<decltype(lldb_private::FreeBSDKernel::PCB::regs)>;
  struct ControlRegisters {
    uint64_t valid;
    lldb_private::RegisterInfo info[NumControlRegs] = {};
    uint32_t indices[NumControlRegs + 1];
    uint64_t values[NumControlRegs];
    lldb_private::RegisterSet set = {"Kernel control registers", "control",
                                     NumControlRegs, indices};
  };
  std::unique_ptr<ControlRegisters> m_control;
  std::unique_ptr<uint8_t[]> m_gpregset;
  std::unique_ptr<uint8_t[]> m_fpregset;
};

#endif // LLDB_SOURCE_PLUGINS_PROCESS_ELF_CORE_REGISTERCONTEXTELFCORE_X86_H
