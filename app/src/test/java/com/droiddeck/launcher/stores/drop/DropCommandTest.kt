package com.droiddeck.launcher.stores.drop

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class DropCommandTest {
    @Test fun acceptsARelativeExecutableAndPlainArguments() {
        assertEquals(
            "bin/game.exe" to listOf("-windowed", "save=one"),
            DropCommand.parse("bin/game.exe", listOf("-windowed", "save=one")),
        )
        assertEquals("game.exe" to emptyList<String>(), DropCommand.parse("\"game.exe\"", emptyList()))
    }

    @Test fun refusesShellMetacharactersAndPaths() {
        assertNull(DropCommand.parse("game.exe", listOf("a;b")))
        assertNull(DropCommand.parse("game.exe", listOf("$(id)")))
        assertNull(DropCommand.parse("game.exe", listOf("a|b")))
        assertNull(DropCommand.parse("game.exe", listOf("a>b")))
        assertNull(DropCommand.parse("game.exe", listOf("a`id`")))
        assertNull(DropCommand.parse("game.exe", listOf("a\nb")))
        assertNull(DropCommand.parse("game.exe", listOf("a\"b")))
        assertNull(DropCommand.parse("C:/game.exe", emptyList()))
        assertNull(DropCommand.parse("/opt/game.exe", emptyList()))
        assertNull(DropCommand.parse("bin/../game.exe", emptyList()))
        assertNull(DropCommand.parse("bin//game.exe", emptyList()))
    }

    @Test fun refusesNonWindowsAndSpacedCommands() {
        assertNull(DropCommand.parse("game", emptyList()))
        assertNull(DropCommand.parse("game.sh", emptyList()))
        assertNull(DropCommand.parse("my game.exe", emptyList()))
        assertNull(DropCommand.parse("", emptyList()))
    }
}
