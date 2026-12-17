using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using NetSentinel.Core;
using NetSentinel.Data;
using NetSentinel.Services;
using NetSentinel.Snmp;

namespace NetSentinel.Polling;

public sealed class PollWorker : BackgroundService
{
    private readonly IServiceScopeFactory _scopes;
    private readonly DevicePoller _poller;
    private readonly IOptions<SnmpOptions> _options;
    private readonly ILogger<PollWorker> _logger;

    public PollWorker(
        IServiceScopeFactory scopes,
        DevicePoller poller,
        IOptions<SnmpOptions> options,
        ILogger<PollWorker> logger)
    {
        _scopes = scopes;
        _poller = poller;
        _options = options;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(1), stoppingToken);
        }
        catch (OperationCanceledException)
        {
            return;
        }

        try
        {
            await SpreadAsync(everyone: true, stoppingToken);
        }
        catch (OperationCanceledException)
        {
            return;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Could not spread poll times");
        }

        var limit = Math.Max(1, _options.Value.MaxConcurrentPolls);
        var dispatcher = new PollDispatcher(limit);
        var running = new Dictionary<int, Task>();
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await CollectFinishedAsync(running, dispatcher);
                await SpreadAsync(everyone: false, stoppingToken);
                var slots = limit - dispatcher.InFlight;
                if (slots > 0)
                {
                    var due = await DueIdsAsync(slots, running.Keys, stoppingToken);
                    foreach (var id in dispatcher.Start(due))
                    {
                        running[id] = PollDeviceAsync(id, stoppingToken);
                    }
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Poll scheduler failed");
            }

            try
            {
                await Task.Delay(TimeSpan.FromMilliseconds(250), stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }

        try
        {
            await Task.WhenAll(running.Values);
        }
        catch (Exception ex) when (ex is OperationCanceledException or AggregateException)
        {
        }
    }

    private async Task CollectFinishedAsync(Dictionary<int, Task> running, PollDispatcher dispatcher)
    {
        var finished = running.Where(item => item.Value.IsCompleted).Select(item => item.Key).ToList();
        foreach (var id in finished)
        {
            var task = running[id];
            running.Remove(id);
            dispatcher.Finish(id);
            try
            {
                await task;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogError(ex, "Poll failed for device {Id}", id);
            }
        }
    }

    private async Task<List<int>> DueIdsAsync(int slots, IEnumerable<int> inFlight, CancellationToken cancellationToken)
    {
        using var scope = _scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var now = DateTime.UtcNow;
        var busy = inFlight.ToList();
        var query = db.Devices.AsNoTracking()
            .Where(device => device.Enabled && device.NextPollAt != null && device.NextPollAt <= now);
        if (busy.Count > 0)
        {
            query = query.Where(device => !busy.Contains(device.Id));
        }

        return await query
            .OrderBy(device => device.NextPollAt)
            .ThenBy(device => device.Id)
            .Select(device => device.Id)
            .Take(slots)
            .ToListAsync(cancellationToken);
    }

    private async Task SpreadAsync(bool everyone, CancellationToken cancellationToken)
    {
        using var scope = _scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var catalog = await PolicyStore.LoadAsync(db, cancellationToken);
        var devices = await db.Devices.Where(device => device.Enabled).ToListAsync(cancellationToken);
        var now = DateTime.UtcNow;
        var changed = false;
        foreach (var device in devices)
        {
            var interval = PollSchedule.NormalizeInterval(catalog.Resolve(device).PollIntervalSeconds.Value);
            if (!everyone && !PollSchedule.NeedsSpread(device.NextPollAt, device.ScheduledIntervalSeconds, interval))
            {
                continue;
            }

            device.NextPollAt = PollSchedule.First(now, interval, Random.Shared.Next(interval));
            device.ScheduledIntervalSeconds = interval;
            changed = true;
        }

        if (changed)
        {
            await db.SaveChangesAsync(cancellationToken);
        }
    }

    private async Task PollDeviceAsync(int id, CancellationToken cancellationToken)
    {
        try
        {
            using var scope = _scopes.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
            var device = await db.Devices.Include(item => item.CustomOids).FirstOrDefaultAsync(item => item.Id == id, cancellationToken);
            if (device is null || !device.Enabled)
            {
                return;
            }

            var catalog = await PolicyStore.LoadAsync(db, cancellationToken);
            var effective = catalog.Resolve(device);
            var target = new DevicePollTarget(
                device.Host,
                effective.Port.Value,
                effective.Version.Value,
                effective.Community.Value,
                effective.V3User.Value,
                device.V3Context,
                effective.V3AuthProtocol.Value,
                effective.V3AuthSecret.Value,
                effective.V3PrivProtocol.Value,
                effective.V3PrivSecret.Value,
                device.CustomOids.Select(oid => new CustomOidTarget(oid.Id, oid.Name, oid.Oid)).ToList(),
                effective.TimeoutMs.Value,
                effective.Retries.Value);

            PollResult result;
            try
            {
                result = await _poller.PollAsync(target, cancellationToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                result = new PollResult { SnmpOk = false, Error = ex.Message, SampledAt = DateTime.UtcNow };
            }

            var states = await db.InterfaceStates.Where(state => state.DeviceId == id).ToListAsync(cancellationToken);
            var settings = await db.Settings.OrderBy(item => item.Id).FirstAsync(cancellationToken);
            var previous = device.LastPollAt is null
                ? null
                : new PollSnapshot(
                    device.LastSnmpOk == true,
                    device.LastPingOk,
                    device.LastResponseMs,
                    device.LastSysUpTimeTicks,
                    states.Where(state => state.Present).Select(ToSnapshot).ToList(),
                    Array.Empty<CustomSnapshot>());

            var uptimeReset = UptimeWatch.SameClock(device.LastUptimeSource, result.UptimeSource)
                && CounterMath.IsUptimeReset(device.LastSysUpTimeTicks, result.SysUpTimeTicks, device.LastUptimeSource);
            var countersReset = result.SnmpOk && RebootEvidence.CountersShowRestart(CounterPairs(states, result.Interfaces));
            var uptime = result.SnmpOk
                ? UptimeWatch.Observe(device.LastSysUpTimeTicks, device.LastUptimeSource, device.UptimePendingTicks, result.SysUpTimeTicks, result.UptimeSource)
                : new UptimeDecision(device.LastSysUpTimeTicks, device.LastUptimeSource, device.UptimePendingTicks, false);
            var corroborated = device.UptimeDipCorroborated || countersReset;
            var reboot = RebootEvidence.ShouldOpen(uptime.Alert, device.UptimeDipCorroborated, countersReset, effective.AlertOnReboot.Value);
            if (result.SnmpOk && uptime.Alert && !reboot)
            {
                if (!effective.AlertOnReboot.Value)
                {
                    _logger.LogDebug("Reboot alerts are off for {Name}", device.Name);
                }
                else
                {
                    _logger.LogInformation(
                        "Uptime on {Name} decreased without an interface-counter restart. Not a reboot; baseline updated.",
                        device.Name);
                }
            }
            var currentInterfaces = new List<InterfaceSnapshot>();
            var trunkKnown = (result.TrunkWalkSucceeded && result.TrunkByIndex.Count > 0) || states.Any(state => state.IsTrunk is not null);
            var monitorRules = effective.InterfaceRules() with { TrunkDataAvailable = trunkKnown };
            if (result.SnmpOk)
            {
                var plan = InterfaceWalk.Plan(
                    states.Select(state => new InterfaceSlot(state.IfIndex, state.Present, state.AbsentPolls)).ToList(),
                    result.Interfaces.Select(reading => reading.IfIndex).ToList(),
                    result.InterfaceWalkFailed,
                    result.InterfaceWalkError);
                if (!plan.Accept)
                {
                    _logger.LogWarning(
                        "Interface table for {Name} ({Host}) kept: {Reason}",
                        device.Name,
                        device.Host,
                        plan.Reason);
                    device.LastInterfaceError = plan.Reason;
                    device.InterfaceWalkMisses++;
                    IReadOnlyList<OperProbe> probes = Array.Empty<OperProbe>();
                    try
                    {
                        probes = _poller.ReadOperStatus(
                            target,
                            states.Where(state => state.Present && state.Monitored).Select(state => state.IfIndex).ToList());
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        _logger.LogWarning(ex, "Interface status probe failed for {Name}", device.Name);
                    }

                    ApplyOperProbes(states, probes);
                    currentInterfaces.AddRange(states.Where(state => state.Present).Select(ToSnapshot));
                }
                else
                {
                    device.LastInterfaceError = null;
                    device.InterfaceWalkMisses = 0;
                    var presence = plan.Rows.ToDictionary(row => row.IfIndex);
                    var seen = new HashSet<int>();
                    foreach (var reading in result.Interfaces)
                    {
                        seen.Add(reading.IfIndex);
                        var state = states.FirstOrDefault(item => item.IfIndex == reading.IfIndex);
                        var keepCounters = state is { Present: true, CounterBits: 64 } && !result.InterfaceExtensionsWalked;
                        double? inBps = null;
                        double? outBps = null;
                        double? inUtil = null;
                        double? outUtil = null;
                        if (keepCounters)
                        {
                            inBps = state!.InBps;
                            outBps = state.OutBps;
                            inUtil = state.InUtil;
                            outUtil = state.OutUtil;
                        }
                        else if (state is { Present: true } && state.CounterBits == reading.CounterBits)
                        {
                            var elapsed = (result.SampledAt - state.UpdatedAt).TotalSeconds;
                            inBps = CounterMath.BitsPerSecond(CounterStorage.Unpack(state.InOctets), reading.InOctets, reading.CounterBits, elapsed, uptimeReset);
                            outBps = CounterMath.BitsPerSecond(CounterStorage.Unpack(state.OutOctets), reading.OutOctets, reading.CounterBits, elapsed, uptimeReset);
                            inUtil = CounterMath.UtilizationPercent(inBps, reading.SpeedBps);
                            outUtil = CounterMath.UtilizationPercent(outBps, reading.SpeedBps);
                        }

                        if (state is null)
                        {
                            state = new InterfaceState { DeviceId = id, IfIndex = reading.IfIndex };
                            db.InterfaceStates.Add(state);
                            states.Add(state);
                        }

                        state.IfDescr = reading.IfDescr;
                        if (result.InterfaceExtensionsWalked || !string.IsNullOrWhiteSpace(reading.IfName))
                        {
                            state.IfName = reading.IfName;
                        }

                        if (result.InterfaceExtensionsWalked || !string.IsNullOrWhiteSpace(reading.IfAlias))
                        {
                            state.IfAlias = reading.IfAlias;
                        }

                        state.AdminStatus = reading.AdminStatus;
                        state.OperStatus = reading.OperStatus;
                        if (result.InterfaceExtensionsWalked || state.SpeedBps == 0)
                        {
                            state.SpeedBps = CounterStorage.Pack(reading.SpeedBps);
                        }

                        if (!keepCounters)
                        {
                            state.InOctets = CounterStorage.Pack(reading.InOctets);
                            state.OutOctets = CounterStorage.Pack(reading.OutOctets);
                            state.CounterBits = reading.CounterBits;
                            state.UpdatedAt = result.SampledAt;
                        }

                        state.InBps = inBps;
                        state.OutBps = outBps;
                        state.InUtil = inUtil;
                        state.OutUtil = outUtil;
                        var slot = presence[reading.IfIndex];
                        state.Present = slot.Present;
                        state.AbsentPolls = slot.Misses;
                        if (reading.IfType > 0 || !string.IsNullOrWhiteSpace(state.IfName) || !string.IsNullOrWhiteSpace(state.IfDescr))
                        {
                            state.IsPortChannel = TrunkPorts.IsPortChannel(reading.IfType, state.IfName, state.IfDescr);
                        }

                        if (result.TrunkWalkSucceeded && result.TrunkByIndex.Count > 0)
                        {
                            state.IsTrunk = result.TrunkByIndex.TryGetValue(state.IfIndex, out var trunk) && trunk;
                        }

                        var name = string.IsNullOrWhiteSpace(state.IfName) ? reading.IfName : state.IfName;
                        var alias = string.IsNullOrWhiteSpace(state.IfAlias) ? reading.IfAlias : state.IfAlias;
                        var monitored = InterfaceMonitor.Evaluate(
                            new InterfaceIdentity(name, state.IfDescr, alias, state.AdminStatus, state.OperStatus, state.IsTrunk, state.IsPortChannel),
                            monitorRules,
                            state.MonitorOverride);
                        state.Monitored = monitored;

                        if (monitored)
                        {
                            db.InterfaceSamples.Add(new InterfaceSample
                            {
                                DeviceId = id,
                                IfIndex = reading.IfIndex,
                                Timestamp = result.SampledAt,
                                OperStatus = reading.OperStatus,
                                InBps = inBps,
                                OutBps = outBps,
                                InUtil = inUtil,
                                OutUtil = outUtil
                            });
                        }

                        currentInterfaces.Add(new InterfaceSnapshot(
                            reading.IfIndex,
                            state.IfDescr,
                            state.IfName,
                            state.AdminStatus,
                            state.OperStatus,
                            inBps,
                            outBps,
                            inUtil,
                            outUtil,
                            monitored,
                            state.IfAlias));
                    }

                    foreach (var state in states)
                    {
                        if (seen.Contains(state.IfIndex) || !presence.TryGetValue(state.IfIndex, out var slot))
                        {
                            continue;
                        }

                        state.Present = slot.Present;
                        state.AbsentPolls = slot.Misses;
                        if (result.TrunkWalkSucceeded && result.TrunkByIndex.Count > 0)
                        {
                            state.IsTrunk = result.TrunkByIndex.TryGetValue(state.IfIndex, out var missedTrunk) && missedTrunk;
                        }

                        if (state.Present)
                        {
                            state.Monitored = InterfaceMonitor.Evaluate(
                                new InterfaceIdentity(state.IfName ?? "", state.IfDescr ?? "", state.IfAlias ?? "", state.AdminStatus, state.OperStatus, state.IsTrunk, state.IsPortChannel),
                                monitorRules,
                                state.MonitorOverride);
                            currentInterfaces.Add(ToSnapshot(state));
                        }
                    }
                }

                await ReplaceDiscoveredLinksAsync(db, device.Id, result.Neighbors, states, cancellationToken);
            }

            var customs = new List<CustomSnapshot>();
            if (result.SnmpOk)
            {
                foreach (var reading in result.CustomOids)
                {
                    var entity = device.CustomOids.FirstOrDefault(item => item.Id == reading.Id);
                    double? rate = null;
                    if (entity is not null
                        && reading.CounterBits is int bits
                        && ulong.TryParse(reading.RawValue, out var currentCounter)
                        && entity.LastRaw is not null
                        && ulong.TryParse(entity.LastRaw, out var previousCounter)
                        && entity.LastAt is DateTime lastAt)
                    {
                        rate = CounterMath.UnitsPerSecond(previousCounter, currentCounter, bits, (result.SampledAt - lastAt).TotalSeconds, uptimeReset);
                    }

                    if (entity is not null)
                    {
                        entity.LastRaw = reading.RawValue;
                        entity.LastNumeric = reading.NumericValue;
                        entity.LastRate = rate;
                        entity.LastAt = result.SampledAt;
                    }

                    if (reading.Id > 0)
                    {
                        db.CustomOidSamples.Add(new CustomOidSample
                        {
                            DeviceId = id,
                            CustomOidId = reading.Id,
                            Timestamp = result.SampledAt,
                            RawValue = reading.RawValue,
                            NumericValue = reading.NumericValue,
                            RatePerSecond = rate,
                            CounterBits = reading.CounterBits
                        });
                    }

                    customs.Add(new CustomSnapshot(reading.Id, reading.Name, reading.NumericValue, rate));
                }
            }

            db.DeviceSamples.Add(new DeviceSample
            {
                DeviceId = id,
                Timestamp = result.SampledAt,
                PingOk = result.PingOk == true,
                PingKnown = result.PingOk is not null,
                SnmpOk = result.SnmpOk,
                ResponseMs = result.ResponseTimeMs,
                SysUpTimeTicks = result.SysUpTimeTicks
            });

            if (result.SnmpOk)
            {
                device.ConsecutiveFailures = 0;
                device.LastSysDescr = result.SysDescr;
                device.LastSysName = result.SysName;
                device.LastSysUpTimeTicks = uptime.StoredTicks;
                device.LastUptimeSource = uptime.StoredSource;
                device.UptimePendingTicks = uptime.PendingTicks;
                device.UptimeDipCorroborated = uptime.PendingTicks is not null && corroborated;
                device.LastError = null;
            }
            else
            {
                device.ConsecutiveFailures++;
                device.LastError = result.Error;
            }

            device.LastPingOk = result.PingOk;
            device.LastSnmpOk = result.SnmpOk;
            device.LastResponseMs = result.ResponseTimeMs;
            device.LastPollAt = result.SampledAt;
            var interval = PollSchedule.NormalizeInterval(effective.PollIntervalSeconds.Value);
            var scheduledAt = device.NextPollAt ?? DateTime.UtcNow;
            if (PollSchedule.NeedsSpread(device.NextPollAt, device.ScheduledIntervalSeconds, interval))
            {
                device.NextPollAt = PollSchedule.First(DateTime.UtcNow, interval, Random.Shared.Next(interval));
            }
            else
            {
                var cap = PollSchedule.JitterCap(interval);
                var jitter = cap == 0 ? 0 : Random.Shared.Next(cap + 1);
                device.NextPollAt = PollSchedule.Next(scheduledAt, DateTime.UtcNow, interval, jitter);
            }

            device.ScheduledIntervalSeconds = interval;
            AlertTransition? haAlert = null;
            if (result.SnmpOk && result.HaRead)
            {
                haAlert = ApplyHaResult(device, result, effective.AlertOnHaChange.Value);
            }

            var locationKey = LocationGroups.KeyFor(device.Location);
            var rules = (await db.Rules.AsNoTracking()
                .Where(rule => rule.Enabled)
                .ToListAsync(cancellationToken))
                .Where(rule => RuleService.Applies(rule.DeviceId, rule.LocationKey, device.Id, locationKey))
                .ToList();
            var openAlerts = await db.Alerts.AsNoTracking()
                .Where(alert => alert.DeviceId == device.Id && alert.State != AlertState.Resolved)
                .Select(alert => new { alert.DedupKey, alert.Kind, alert.Severity })
                .ToListAsync(cancellationToken);
            var openKeys = openAlerts.Select(alert => alert.DedupKey).ToHashSet(StringComparer.Ordinal);
            var scopeKey = $"device:{device.Id}";

            var transitions = AlertEvaluator.Evaluate(
                scopeKey,
                device.Name,
                previous,
                new PollSnapshot(result.SnmpOk, result.PingOk, result.ResponseTimeMs, result.SnmpOk ? uptime.StoredTicks : null, currentInterfaces, customs),
                device.ConsecutiveFailures,
                Math.Max(1, settings.FailureThreshold),
                rules.Select(rule => new AlertRuleModel(rule.Id, rule.Name, rule.Metric, rule.InterfaceFilter, rule.Operator, rule.Threshold, rule.Severity)).ToList(),
                openKeys);
            if (haAlert is not null)
            {
                transitions.Add(haAlert);
            }

            var staleKey = scopeKey + ":interfaces:stale";
            if (result.SnmpOk && InterfaceWalk.ShouldWarn(device.InterfaceWalkMisses))
            {
                if (!openKeys.Contains(staleKey))
                {
                    transitions.Add(InterfaceDataTransition(scopeKey, device.Name, open: true));
                }
            }
            else if (result.SnmpOk && device.InterfaceWalkMisses == 0 && openKeys.Contains(staleKey))
            {
                transitions.Add(InterfaceDataTransition(scopeKey, device.Name, open: false));
            }

            if (effective.AlertOnReboot.Value)
            {
                var rebootAlert = RebootTransition(scopeKey, device.Name, reboot, uptime.StoredTicks);
                if (rebootAlert is not null && !openKeys.Contains(rebootAlert.DedupKey))
                {
                    transitions.Add(rebootAlert);
                }
            }
            else
            {
                foreach (var alert in openAlerts.Where(item => item.Kind == AlertKind.DeviceReboot))
                {
                    transitions.Add(ResolveRebootAlert(device.Name, alert.DedupKey, alert.Severity));
                }
            }

            var now = DateTime.UtcNow;
            foreach (var transition in transitions)
            {
                if (transition.Type == AlertTransitionType.Open)
                {
                    db.Alerts.Add(new AlertEvent
                    {
                        DeviceId = device.Id,
                        DedupKey = transition.DedupKey,
                        Kind = transition.Kind,
                        Severity = transition.Severity,
                        Message = transition.Message,
                        State = AlertState.Open,
                        IfIndex = transition.IfIndex,
                        RuleId = transition.RuleId,
                        CreatedAt = now
                    });
                    continue;
                }

                var matches = await db.Alerts
                    .Where(alert => alert.DedupKey == transition.DedupKey && alert.State != AlertState.Resolved)
                    .ToListAsync(cancellationToken);
                foreach (var alert in matches)
                {
                    alert.State = AlertState.Resolved;
                    alert.ResolvedAt = now;
                }
            }

            await SaveAsync(db, cancellationToken);
            if (transitions.Count > 0)
            {
                var email = scope.ServiceProvider.GetRequiredService<EmailNotifier>();
                await email.NotifyAsync(device.Name, transitions, cancellationToken);
            }

            _logger.LogInformation(
                "Polled {Name} ({Host}) snmp={Snmp} ping={Ping} interfaces={Interfaces}",
                device.Name,
                device.Host,
                result.SnmpOk,
                result.PingOk,
                result.Interfaces.Count);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogError(ex, "Poll failed for device {Id}", id);
        }
    }

    private static void ApplyOperProbes(IReadOnlyList<InterfaceState> states, IReadOnlyList<OperProbe> probes)
    {
        foreach (var probe in probes)
        {
            var state = states.FirstOrDefault(item => item.IfIndex == probe.IfIndex && item.Present);
            if (state is null)
            {
                continue;
            }

            var updated = InterfaceWalk.WithProbe(
                new InterfaceSnapshot(state.IfIndex, state.IfDescr, state.IfName, state.AdminStatus, state.OperStatus, state.InBps, state.OutBps, state.InUtil, state.OutUtil, state.Monitored, state.IfAlias),
                probe);
            state.AdminStatus = updated.AdminStatus;
            state.OperStatus = updated.OperStatus;
        }
    }

    public static AlertTransition InterfaceDataTransition(string scope, string deviceName, bool open)
        => new(
            open ? AlertTransitionType.Open : AlertTransitionType.Resolve,
            scope + ":interfaces:stale",
            AlertKind.InterfaceStale,
            AlertSeverity.Warning,
            open
                ? $"Interface data unavailable for {deviceName}."
                : $"Interface data for {deviceName} is available again.",
            null,
            null);

    public static AlertTransition? RebootTransition(string scope, string deviceName, bool shouldOpen, long? ticks)
    {
        if (!shouldOpen || ticks is not long confirmed)
        {
            return null;
        }

        return new AlertTransition(
            AlertTransitionType.Open,
            $"{scope}:reboot:{confirmed.ToString(System.Globalization.CultureInfo.InvariantCulture)}",
            AlertKind.DeviceReboot,
            AlertSeverity.Warning,
            $"Device {deviceName} rebooted (uptime decreased).",
            null,
            null);
    }

    public static AlertTransition ResolveRebootAlert(string deviceName, string dedupKey, AlertSeverity severity)
        => new(
            AlertTransitionType.Resolve,
            dedupKey,
            AlertKind.DeviceReboot,
            severity,
            $"Reboot alerts are off for {deviceName}.",
            null,
            null);

    private static List<CounterSample> CounterPairs(IReadOnlyList<InterfaceState> states, IReadOnlyList<InterfaceReading> readings)
    {
        var pairs = new List<CounterSample>();
        foreach (var state in states)
        {
            if (!state.Present || state.OperStatus != 1)
            {
                continue;
            }

            var reading = readings.FirstOrDefault(item => item.IfIndex == state.IfIndex);
            if (reading is null || reading.CounterBits != state.CounterBits)
            {
                continue;
            }

            pairs.Add(new CounterSample(CounterStorage.Unpack(state.InOctets), reading.InOctets, state.CounterBits));
        }

        return pairs;
    }

    public static AlertTransition? ApplyHaResult(Device device, PollResult result, bool alertOnHaChange)
    {
        if (!result.SnmpOk || !result.HaRead)
        {
            return null;
        }

        var decision = HaAlerts.Observe(
            $"device:{device.Id}",
            device.Name,
            new HaTrack(
                device.HaCheckedAt is not null,
                device.HaState,
                device.HaPeerState,
                device.HaVendor,
                device.HaPendingState,
                device.HaPendingCount),
            result.HaState,
            result.HaPeerState,
            result.HaVendor,
            alertOnHaChange,
            result.HaProbeFailed);
        device.HaState = decision.State;
        device.HaPeerState = decision.Peer;
        device.HaVendor = decision.Vendor;
        device.HaPendingState = decision.PendingState;
        device.HaPendingCount = decision.PendingCount;
        if (!result.HaProbeFailed)
        {
            device.HaCheckedAt = result.SampledAt;
        }

        return decision.Alert;
    }

    private static async Task ReplaceDiscoveredLinksAsync(
        AppDbContext db,
        int deviceId,
        IReadOnlyList<NeighborObservation> neighbors,
        IReadOnlyList<InterfaceState> states,
        CancellationToken cancellationToken)
    {
        var known = await db.Devices.AsNoTracking()
            .Select(item => new KnownDevice(item.Id, item.Name, item.Host, item.LastSysName))
            .ToListAsync(cancellationToken);
        var interfaces = states.Where(state => state.Present).Select(state => new KnownInterface(
            state.IfIndex,
            state.IfDescr,
            state.IfName,
            state.IfAlias,
            state.InUtil,
            state.OutUtil)).ToList();
        var matched = NeighborMatcher.Match(deviceId, neighbors, known, interfaces);
        var stale = await db.Links
            .Where(link => link.SourceDeviceId == deviceId && (link.Kind == "lldp" || link.Kind == "cdp"))
            .ToListAsync(cancellationToken);
        db.Links.RemoveRange(stale);
        var now = DateTime.UtcNow;
        foreach (var link in matched)
        {
            db.Links.Add(new DeviceLink
            {
                SourceDeviceId = deviceId,
                TargetDeviceId = link.RemoteDeviceId,
                Kind = link.Protocol,
                LocalIfIndex = link.LocalIfIndex,
                LocalPort = link.LocalPort,
                RemotePort = link.RemotePort,
                Utilization = link.Utilization,
                UpdatedAt = now
            });
        }
    }

    private static InterfaceSnapshot ToSnapshot(InterfaceState state) => new(
        state.IfIndex,
        state.IfDescr,
        state.IfName,
        state.AdminStatus,
        state.OperStatus,
        state.InBps,
        state.OutBps,
        state.InUtil,
        state.OutUtil,
        state.Monitored,
        state.IfAlias);

    private static async Task SaveAsync(AppDbContext db, CancellationToken cancellationToken)
    {
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                await db.SaveChangesAsync(cancellationToken);
                return;
            }
            catch (DbUpdateException ex) when (attempt < 4 && ex.InnerException?.Message.Contains("locked", StringComparison.OrdinalIgnoreCase) == true)
            {
                await Task.Delay(80 * (attempt + 1), cancellationToken);
            }
        }
    }
}
