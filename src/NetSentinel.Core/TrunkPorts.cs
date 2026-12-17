namespace NetSentinel.Core;

public static class TrunkPorts
{
    public const int PortChannelType = 161;
    public const string DynamicStatus = "1.3.6.1.4.1.9.9.46.1.6.1.1.14";
    public const string DynamicState = "1.3.6.1.4.1.9.9.46.1.6.1.1.13";

    public static Dictionary<int, bool> FromStatus(IReadOnlyDictionary<int, int> values)
        => Map(values, status => status switch
        {
            1 => true,
            2 => false,
            _ => (bool?)null
        });

    public static Dictionary<int, bool> FromState(IReadOnlyDictionary<int, int> values)
        => Map(values, state => state switch
        {
            1 or 5 => true,
            2 or 3 or 4 => false,
            _ => (bool?)null
        });

    public static bool IsPortChannel(int ifType, string? name, string? descr)
        => ifType == PortChannelType || LooksLikePortChannel(name) || LooksLikePortChannel(descr);

    public static bool LooksLikePortChannel(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        var text = value.Trim();
        if (text.StartsWith("Port-channel", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (text.Length >= 3 && text.StartsWith("Po", StringComparison.Ordinal) && char.IsDigit(text[2]))
        {
            return true;
        }

        return text.Length >= 3 && text.StartsWith("ae", StringComparison.OrdinalIgnoreCase) && char.IsDigit(text[2]);
    }

    public static bool InfoAvailable(IEnumerable<bool?> trunks)
    {
        ArgumentNullException.ThrowIfNull(trunks);
        foreach (var trunk in trunks)
        {
            if (trunk is not null)
            {
                return true;
            }
        }

        return false;
    }

    private static Dictionary<int, bool> Map(IReadOnlyDictionary<int, int> values, Func<int, bool?> classify)
    {
        var result = new Dictionary<int, bool>();
        foreach (var pair in values)
        {
            var trunk = classify(pair.Value);
            if (trunk is bool known)
            {
                result[pair.Key] = known;
            }
        }

        return result;
    }
}
