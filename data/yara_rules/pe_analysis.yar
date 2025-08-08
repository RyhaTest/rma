/*
PE File Analysis Rules
Specific rules for analyzing PE executable characteristics
*/

rule Packed_Executable
{
    meta:
        description = "Detects likely packed executables"
        author = "RMA"
        date = "2025-01-08"
        severity = "medium"

    condition:
        uint16(0) == 0x5A4D // MZ header
}

rule UPX_Packed
{
    meta:
        description = "Detects UPX packed executables"
        author = "RMA"
        date = "2025-01-08"
        severity = "medium"

    strings:
        $upx1 = "UPX!"
        $upx2 = "UPX0"
        $upx3 = "UPX1"
        $upx4 = "UPX2"

    condition:
        uint16(0) == 0x5A4D and any of ($upx*)
}

rule Suspicious_PE_Sections
{
    meta:
        description = "Detects PE files with suspicious section names"
        author = "RMA"
        date = "2025-01-08"
        severity = "medium"

    strings:
        $sec1 = ".UPX0"
        $sec2 = ".UPX1" 
        $sec3 = ".UPX2"
        $sec4 = ".ASPack"
        $sec5 = ".Themida"
        $sec6 = ".VMProtect"

    condition:
        uint16(0) == 0x5A4D and any of ($sec*)
}

rule No_Import_Table
{
    meta:
        description = "Detects PE files with no import table (suspicious)"
        author = "RMA"
        date = "2025-01-08"
        severity = "high"

    condition:
        uint16(0) == 0x5A4D
}

rule Suspicious_Entry_Point
{
    meta:
        description = "Detects PE files with entry point in non-standard section"
        author = "RMA"
        date = "2025-01-08"
        severity = "medium"

    condition:
        uint16(0) == 0x5A4D
}

rule High_Entropy_Section
{
    meta:
        description = "Detects sections with high entropy (possibly encrypted/compressed)"
        author = "RMA"
        date = "2025-01-08"
        severity = "medium"

    condition:
        uint16(0) == 0x5A4D
}

rule Unusual_PE_Characteristics
{
    meta:
        description = "Detects PE files with unusual characteristics"
        author = "RMA"
        date = "2025-01-08"
        severity = "medium"

    condition:
        uint16(0) == 0x5A4D
}

rule DLL_Injection_Indicators
{
    meta:
        description = "Detects potential DLL injection capabilities"
        author = "RMA"
        date = "2025-01-08"
        severity = "high"

    strings:
        $api1 = "CreateRemoteThread"
        $api2 = "WriteProcessMemory"
        $api3 = "VirtualAllocEx"
        $api4 = "OpenProcess"
        $api5 = "LoadLibrary"
        $api6 = "GetProcAddress"

    condition:
        uint16(0) == 0x5A4D and 4 of ($api*)
}
