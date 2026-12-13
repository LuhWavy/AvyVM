/*
 * Stealth OEM SSDT adding ACPI ThermalZone (TZ00) and Power/Fan (PNP0C0B)
 * for Windows acpi.sys -> root\WMI MSAcpi_ThermalZoneTemperature and
 * Win32_PerfFormattedData_Counters_ThermalZoneInformation.
 * Zero VM strings; uses authentic Acer OEMID/TableID (6B/8B).
 */
DefinitionBlock ("ssdt-thermal.aml", "SSDT", 2, "ACRSYS", "ACRPRDCT", 0x00001000)
{
    Scope (\_SB)
    {
        PowerResource (FNP0, 0x00, 0x0000)
        {
            Method (_STA, 0, NotSerialized)
            {
                Return (0x01)
            }

            Method (_ON, 0, NotSerialized)
            {
            }

            Method (_OFF, 0, NotSerialized)
            {
            }
        }

        Device (FAN0)
        {
            Name (_HID, EisaId ("PNP0C0B"))
            Name (_UID, 0x00)
            Name (_PR0, Package (0x01)
            {
                FNP0
            })
        }

        ThermalZone (TZ00)
        {
            Method (_TMP, 0, NotSerialized)
            {
                // 42.0 C in tenths of Kelvin: (42.0 + 273.15) * 10 = 3152 = 0x0C50
                Return (0x0C50)
            }

            Method (_CRT, 0, NotSerialized)
            {
                // 102.0 C critical trip point = 3752 = 0x0EA8
                Return (0x0EA8)
            }

            Method (_PSV, 0, NotSerialized)
            {
                // 87.0 C passive trip point = 3600 = 0x0E10
                Return (0x0E10)
            }

            Method (_AC0, 0, NotSerialized)
            {
                // 55.0 C active cooling trip point = 3282 = 0x0CD2
                Return (0x0CD2)
            }

            Name (_AL0, Package (0x01)
            {
                FAN0
            })
        }
    }
}
