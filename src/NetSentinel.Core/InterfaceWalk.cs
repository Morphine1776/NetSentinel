namespace NetSentinel.Core;

public readonly record struct InterfaceSlot(int IfIndex, bool Present, int Misses);

public sealed class InterfaceWalkPlan
{
    public bool Accept { get; init; }
    public string? Reason { get; init; }
    public IReadOnlyList<InterfaceSlot> Rows { get; init; } = Array.Empty<InterfaceSlot>();
}

public readonly record struct OperProbe(int IfIndex, int AdminStatus, int OperStatus);

public static class InterfaceWalk
{
    public const int MissesBeforeHide = 3;
    public const int StalePolls = 3;

    public static bool ShouldWarn(int consecutiveFailedWalks) => consecutiveFailedWalks >= StalePolls;

    public static InterfaceSnapshot WithProbe(InterfaceSnapshot iface, OperProbe probe)
    {
        if (probe.IfIndex != iface.IfIndex || probe.OperStatus <= 0)
        {
            return iface;
        }

        var admin = probe.AdminStatus > 0 ? probe.AdminStatus : iface.AdminStatus;
        return iface with { AdminStatus = admin, OperStatus = probe.OperStatus };
    }

    public static InterfaceWalkPlan Plan(
        IReadOnlyList<InterfaceSlot> stored,
        IReadOnlyList<int> returnedIndexes,
        bool failed,
        string? failure)
    {
        ArgumentNullException.ThrowIfNull(stored);
        ArgumentNullException.ThrowIfNull(returnedIndexes);
        var previouslyPresent = 0;
        foreach (var slot in stored)
        {
            if (slot.Present)
            {
                previouslyPresent++;
            }
        }

        var returned = new HashSet<int>();
        foreach (var index in returnedIndexes)
        {
            returned.Add(index);
        }

        var reason = Reject(previouslyPresent, returned.Count, failed, failure);
        if (reason is not null)
        {
            return new InterfaceWalkPlan
            {
                Accept = false,
                Reason = reason,
                Rows = stored.ToArray()
            };
        }

        var rows = new List<InterfaceSlot>(stored.Count + returned.Count);
        var known = new HashSet<int>();
        foreach (var slot in stored)
        {
            known.Add(slot.IfIndex);
            if (returned.Contains(slot.IfIndex))
            {
                rows.Add(new InterfaceSlot(slot.IfIndex, true, 0));
                continue;
            }

            if (!slot.Present)
            {
                rows.Add(slot);
                continue;
            }

            var misses = slot.Misses + 1;
            rows.Add(new InterfaceSlot(slot.IfIndex, misses < MissesBeforeHide, misses));
        }

        foreach (var index in returned)
        {
            if (known.Add(index))
            {
                rows.Add(new InterfaceSlot(index, true, 0));
            }
        }

        return new InterfaceWalkPlan { Accept = true, Rows = rows };
    }

    private static string? Reject(int previouslyPresent, int returnedCount, bool failed, string? failure)
    {
        if (failed)
        {
            return string.IsNullOrWhiteSpace(failure) ? "Interface walk failed." : failure.Trim();
        }

        if (previouslyPresent > 0 && returnedCount == 0)
        {
            return "Interface walk returned no rows.";
        }

        if (previouslyPresent >= 8 && returnedCount * 4 < previouslyPresent)
        {
            return $"Interface walk returned {returnedCount} rows after {previouslyPresent} were known.";
        }

        return null;
    }
}
