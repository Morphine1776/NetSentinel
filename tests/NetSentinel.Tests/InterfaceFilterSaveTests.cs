using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using NetSentinel.Core;
using NetSentinel.Data;
using NetSentinel.Pages;
using NetSentinel.Pages.Devices;
using NetSentinel.Services;

namespace NetSentinel.Tests;

public class InterfaceFilterSaveTests
{
    [Fact]
    public async Task Unchecking_filter_overrides_clears_the_device_values()
    {
        await using var db = await NewDatabaseAsync();
        var device = await AddDeviceAsync(db);
        device.IfIncludePattern = "Gi1/0/*";
        device.IfExcludePattern = "vlan*";
        device.IfPatternSyntax = "regex";
        device.IfMatchFields = "name";
        device.IfExcludeAdminDown = true;
        device.IfRequireAlias = true;
        device.UnmonitorDown = true;
        await db.SaveChangesAsync();
        var id = device.Id;
        db.ChangeTracker.Clear();

        var page = new DetailModel(db, new InterfaceMonitorService(db));
        await page.OnPostFiltersAsync(
            id,
            new InterfacePolicyInput
            {
                IncludePattern = "Gi1/0/*",
                ExcludePattern = "vlan*",
                Syntax = "regex",
                MatchName = true,
                MatchDescr = false,
                MatchAlias = false,
                ExcludeAdminDown = true,
                RequireAlias = true
            },
            useInclude: false,
            useExclude: false,
            useSyntax: false,
            useMatch: false,
            useAdmin: false,
            useAlias: false,
            useUnmonitor: false,
            unmonitorDown: true,
            useTrunks: false,
            onlyTrunks: false,
            showUnmonitored: false);

        Assert.Equal(1, await db.Devices.CountAsync());
        var saved = await db.Devices.SingleAsync();
        Assert.Equal(id, saved.Id);
        Assert.Null(saved.IfIncludePattern);
        Assert.Null(saved.IfExcludePattern);
        Assert.Null(saved.IfPatternSyntax);
        Assert.Null(saved.IfMatchFields);
        Assert.Null(saved.IfExcludeAdminDown);
        Assert.Null(saved.IfRequireAlias);
        Assert.Null(saved.UnmonitorDown);
    }

    [Fact]
    public async Task Filter_override_round_trip_turns_a_pattern_on_and_then_off()
    {
        await using var db = await NewDatabaseAsync();
        var device = await AddDeviceAsync(db);
        var page = new DetailModel(db, new InterfaceMonitorService(db));
        var input = new InterfacePolicyInput { IncludePattern = "*uplink*", Syntax = "glob", MatchName = true, MatchDescr = true, MatchAlias = true };

        await page.OnPostFiltersAsync(device.Id, input, true, false, false, false, false, false, false, false, false, false, false);
        Assert.Equal("*uplink*", (await db.Devices.SingleAsync()).IfIncludePattern);

        db.ChangeTracker.Clear();
        await page.OnPostFiltersAsync(device.Id, input, false, false, false, false, false, false, false, false, false, false, false);
        var saved = await db.Devices.SingleAsync();
        Assert.Equal(device.Id, saved.Id);
        Assert.Null(saved.IfIncludePattern);
        Assert.Equal(1, await db.Devices.CountAsync());
    }

    [Fact]
    public async Task Location_filter_override_can_be_cleared()
    {
        await using var db = await NewDatabaseAsync();
        await AddDeviceAsync(db);
        var page = new PoliciesModel(db)
        {
            LocationKey = "FMC",
            LocationForm = new PolicyForm { UseIfInclude = true, IfInclude = "Gi1/0/*", UseIfSyntax = true, IfSyntax = "glob" }
        };
        await page.OnPostLocationAsync();
        Assert.Equal("Gi1/0/*", (await LocationAsync(db)).IfIncludePattern);

        page.LocationForm = new PolicyForm();
        await page.OnPostLocationAsync();
        var location = await LocationAsync(db);
        Assert.Null(location.IfIncludePattern);
        Assert.Null(location.IfPatternSyntax);
        Assert.Equal(1, await db.Devices.CountAsync());
    }

    [Fact]
    public async Task A_named_custom_rule_saves_for_every_device_by_default()
    {
        await using var db = await NewDatabaseAsync();
        var rules = new RuleService(db);
        var saved = await rules.SaveAsync(new RuleInput
        {
            Name = "inlet hot",
            Scope = "",
            Metric = RuleMetrics.ValueMetric("Switch 1 Slot 1 Temp: Inlet_A"),
            Operator = ThresholdOperator.GreaterThan,
            Threshold = 40,
            Severity = AlertSeverity.Warning,
            Enabled = true
        });

        Assert.Empty(saved.Errors);
        var rule = saved.Rule;
        Assert.NotNull(rule);
        Assert.Null(rule!.DeviceId);
        Assert.Null(rule.LocationKey);
        Assert.Equal("custom:Switch 1 Slot 1 Temp: Inlet_A", rule.Metric);
        Assert.True(RuleService.Applies(rule.DeviceId, rule.LocationKey, 3, "FMC"));
        Assert.True(RuleService.Applies(rule.DeviceId, rule.LocationKey, 8, "MDF"));
        Assert.False(RuleService.Applies(9, null, 3, "FMC"));
        Assert.True(RuleService.Applies(null, "FMC", 3, "FMC"));
        Assert.False(RuleService.Applies(null, "FMC", 3, "MDF"));
    }

    private static async Task<MonitorPolicy> LocationAsync(AppDbContext db)
        => await db.Policies.SingleAsync(policy => policy.Scope == "location" && policy.LocationKey == "FMC");

    private static async Task<AppDbContext> NewDatabaseAsync()
    {
        var path = Path.Combine(Path.GetTempPath(), "netsentinel-filters-" + Guid.NewGuid().ToString("n") + ".db");
        var options = new DbContextOptionsBuilder<AppDbContext>().UseSqlite($"Data Source={path}").Options;
        var db = new AppDbContext(options);
        await db.Database.EnsureCreatedAsync();
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Snmp:TimeoutMs"] = "2000",
            ["Snmp:Retries"] = "1"
        }).Build();
        await DbInitializer.SeedAsync(db, configuration);
        return db;
    }

    private static async Task<Device> AddDeviceAsync(AppDbContext db)
    {
        var now = DateTime.UtcNow;
        var device = new Device { Name = "fw", Host = "10.1.1.1", Location = "FMC", CreatedAt = now, UpdatedAt = now };
        db.Devices.Add(device);
        await db.SaveChangesAsync();
        await PolicyStore.EnsureLocationsAsync(db);
        await db.SaveChangesAsync();
        return device;
    }
}
