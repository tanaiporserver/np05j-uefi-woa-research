## @file
#  DeviceBuild.py — Project Mu Stuart Builder for NP05J Gunyah EL2 Guest EDK2 FV
#  SPDX-License-Identifier: BSD-2-Clause-Patent
##

import logging
import os

from edk2toolext.environment import shell_environment
from edk2toolext.environment.uefi_build import UefiBuilder
from edk2toolext.invocables.edk2_platform_build import BuildSettingsManager
from edk2toolext.invocables.edk2_setup import SetupSettingsManager
from edk2toolext.invocables.edk2_update import UpdateSettingsManager
from edk2toolext.invocables.edk2_parse import ParseSettingsManager


class CommonPlatform:
    PackagesSupported = ("np05jGunyahGuestPkg",)
    ArchSupported = ("AARCH64",)
    TargetsSupported = ("DEBUG", "RELEASE")
    Scopes = ("np05jGunyahGuest", "gcc_aarch64_linux", "edk2-build")
    WorkspaceRoot = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
    PackagesPath = (
        "Platforms/ZTE",
        "Common/Mu",
        "Common/Mu_OEM_Sample",
        "Mu_Basecore",
        "Silicon/Silicium",
    )


class SettingsManager(UpdateSettingsManager, SetupSettingsManager, ParseSettingsManager):
    def GetPackagesSupported(self):
        return CommonPlatform.PackagesSupported

    def GetArchitecturesSupported(self):
        return CommonPlatform.ArchSupported

    def GetTargetsSupported(self):
        return CommonPlatform.TargetsSupported

    def GetRequiredSubmodules(self):
        return []

    def SetArchitectures(self, list_of_requested_architectures):
        self.ActualArchitectures = list_of_requested_architectures

    def GetWorkspaceRoot(self):
        return CommonPlatform.WorkspaceRoot

    def GetActiveScopes(self):
        return CommonPlatform.Scopes

    def GetPlatformDscAndConfig(self):
        return ("np05jGunyahGuestPkg/np05jGunyahGuest.dsc", {})

    def GetName(self):
        return "np05jGunyahGuest"

    def GetPackagesPath(self):
        return CommonPlatform.PackagesPath


class PlatformBuilder(UefiBuilder, BuildSettingsManager):
    def __init__(self):
        UefiBuilder.__init__(self)

    def AddCommandLineOptions(self, parserObj):
        parserObj.add_argument("-a", "--arch", dest="build_arch", type=str, default="AARCH64")

    def RetrieveCommandLineOptions(self, args):
        pass

    def GetWorkspaceRoot(self):
        return CommonPlatform.WorkspaceRoot

    def GetPackagesPath(self):
        result = [shell_environment.GetBuildVars().GetValue("FEATURE_CONFIG_PATH", "")]
        for a in CommonPlatform.PackagesPath:
            result.append(a)
        return result

    def GetActiveScopes(self):
        return CommonPlatform.Scopes

    def GetName(self):
        return "np05jGunyahGuestPkg"

    def GetLoggingLevel(self, loggerType):
        return logging.INFO

    def SetPlatformEnv(self):
        self.env.SetValue("PRODUCT_NAME", "np05jGunyahGuest", "Platform Hardcoded")
        self.env.SetValue("ACTIVE_PLATFORM", "np05jGunyahGuestPkg/np05jGunyahGuest.dsc", "Platform Hardcoded")
        self.env.SetValue("TARGET_ARCH", "AARCH64", "Platform Hardcoded")
        self.env.SetValue("TOOL_CHAIN_TAG", "CLANGPDB", "set default to clangpdb")
        self.env.SetValue("EMPTY_DRIVE", "FALSE", "Default")
        self.env.SetValue("RUN_TESTS", "FALSE", "Default")
        self.env.SetValue("SHUTDOWN_AFTER_RUN", "FALSE", "Default")
        self.env.SetValue("BLD_*_FD_BASE", self.env.GetValue("FD_BASE") or "0x80200000", "Default")
        self.env.SetValue("BLD_*_FD_SIZE", self.env.GetValue("FD_SIZE") or "0x00180000", "Default")
        self.env.SetValue("BLD_*_FD_BLOCKS", self.env.GetValue("FD_BLOCKS") or "0x180", "Default")
        return 0

    def PlatformPreBuild(self):
        return 0

    def PlatformPostBuild(self):
        return 0

    def FlashRomImage(self):
        return 0


if __name__ == "__main__":
    import argparse
    import sys
    from edk2toolext.invocables.edk2_platform_build import Edk2PlatformBuild

    SCRIPT_PATH = os.path.relpath(__file__)
    parser = argparse.ArgumentParser(add_help=False)
    args, remaining = parser.parse_known_args()
    sys.argv = ["stuart", "-c", SCRIPT_PATH] + remaining
    Edk2PlatformBuild().Invoke()
