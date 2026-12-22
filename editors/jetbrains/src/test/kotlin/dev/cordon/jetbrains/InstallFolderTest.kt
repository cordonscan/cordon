package dev.cordon.jetbrains

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class InstallFolderTest {
    private fun archive(vararg entries: Pair<String, String>): Path {
        val file = Files.createTempFile("cordon-test-", ".zip")
        ZipOutputStream(Files.newOutputStream(file)).use { zip ->
            for ((name, text) in entries) {
                zip.putNextEntry(ZipEntry(name))
                zip.write(text.toByteArray())
                zip.closeEntry()
            }
        }
        return file
    }

    @Test
    fun anArchivePickedFromDiskIsUnpackedAndReadNotSkipped() {
        val zip = archive("hook/package.json" to """{"scripts":{"postinstall":"node x.js"}}""", "hook/lib/a.jar" to "jar")
        val resolved = InstallFolder.of(zip)!!
        val unpacked = resolved.folder
        assertTrue(Files.isDirectory(unpacked))
        assertEquals("""{"scripts":{"postinstall":"node x.js"}}""", Files.readString(unpacked.resolve("hook/package.json")))
        resolved.close()
        assertFalse("the temporary folder is removed after the check", Files.exists(unpacked))
        assertTrue("the person's archive is left alone", Files.exists(zip))
    }

    @Test
    fun aFolderIsReadWhereItIsAndNeverRemoved() {
        val folder = Files.createTempDirectory("cordon-test-")
        val resolved = InstallFolder.of(folder)!!
        assertEquals(folder, resolved.folder)
        resolved.close()
        assertTrue(Files.exists(folder))
    }

    @Test
    fun nothingThereGivesNoFolder() {
        assertNull(InstallFolder.of(null))
        assertNull(InstallFolder.of(Files.createTempDirectory("cordon-test-").resolve("gone")))
    }

    @Test
    fun anEntryThatLeavesTheFolderIsRefused() {
        val zip = archive("../escaped.txt" to "x")
        try {
            InstallFolder.of(zip)
            fail("an entry outside the folder must be refused")
        } catch (problem: IOException) {
            assertTrue(problem.message!!.contains("leaves the folder"))
        }
    }

    @Test
    fun theNoticeSaysWhyACheckCouldNotBeDone() {
        val text = InstallCheck.message(
            "acme.two", "2.0.0", null, InstallCheck.Outcome.UNCHECKED, InstallCheck.Action.DISABLE,
            "the scanner did not answer in time",
        )
        assertTrue(text.contains("could not check it (the scanner did not answer in time), so it is treated as not passing"))
    }
}
