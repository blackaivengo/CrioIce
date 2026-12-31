using CrioIce.Cli;
using CrioIce.Core;

namespace CrioIce.Tests;

public sealed class CommandLineTests
{
    [Fact]
    public void NoArgumentsShowsHelp()
    {
        var options = CommandLine.Parse([]);

        Assert.Equal(CliCommand.Help, options.Command);
        Assert.Null(options.Error);
    }

    [Theory]
    [InlineData("status", CliCommand.Status)]
    [InlineData("LIST", CliCommand.List)]
    [InlineData("alerts", CliCommand.Alerts)]
    [InlineData("version", CliCommand.Version)]
    [InlineData("--help", CliCommand.Help)]
    public void CommandsAreRecognised(string word, CliCommand expected)
    {
        Assert.Equal(expected, CommandLine.Parse([word]).Command);
    }

    [Fact]
    public void ListTakesItsFilters()
    {
        var options = CommandLine.Parse(["list", "--unsafe", "--verdict", "unsigned", "--json", "--local"]);

        Assert.Equal(CliCommand.List, options.Command);
        Assert.True(options.UnsafeOnly);
        Assert.Equal(Verdict.Unsigned, options.Verdict);
        Assert.True(options.Json);
        Assert.True(options.Local);
        Assert.Null(options.Error);
    }

    [Fact]
    public void DriversTakesItsFilter()
    {
        Assert.Equal(CliCommand.Drivers, CommandLine.Parse(["drivers"]).Command);
        Assert.True(CommandLine.Parse(["drivers", "--flagged", "--json"]).UnsafeOnly);
        Assert.NotNull(CommandLine.Parse(["drivers", "--unsafe"]).Error);
        Assert.NotNull(CommandLine.Parse(["list", "--flagged"]).Error);
    }

    [Fact]
    public void InspectNeedsAProcessId()
    {
        Assert.Equal(1234, CommandLine.Parse(["inspect", "1234"]).Pid);
        Assert.NotNull(CommandLine.Parse(["inspect"]).Error);
        Assert.NotNull(CommandLine.Parse(["inspect", "abc"]).Error);
        Assert.NotNull(CommandLine.Parse(["inspect", "-5"]).Error);
    }

    [Fact]
    public void MistakesAreExplained()
    {
        Assert.NotNull(CommandLine.Parse(["frobnicate"]).Error);
        Assert.NotNull(CommandLine.Parse(["list", "--verdict"]).Error);
        Assert.NotNull(CommandLine.Parse(["list", "--verdict", "purple"]).Error);
        Assert.NotNull(CommandLine.Parse(["status", "--unsafe"]).Error);
        Assert.NotNull(CommandLine.Parse(["list", "extra"]).Error);
    }

    [Theory]
    [InlineData("system", Verdict.System)]
    [InlineData("Trusted", Verdict.Trusted)]
    [InlineData("signed-unknown", Verdict.SignedUnknownPublisher)]
    [InlineData("unsigned", Verdict.Unsigned)]
    [InlineData("suspicious", Verdict.Suspicious)]
    [InlineData("malicious", Verdict.Malicious)]
    public void VerdictNamesAreParsed(string text, Verdict expected)
    {
        Assert.Equal(expected, CommandLine.ParseVerdict(text));
    }

    [Fact]
    public void EveryVerdictHasALabel()
    {
        foreach (var verdict in Enum.GetValues<Verdict>())
        {
            Assert.False(string.IsNullOrWhiteSpace(CommandLine.Label(verdict)));
        }

        Assert.Equal("Not inspected", CommandLine.Label(null));
    }
}
