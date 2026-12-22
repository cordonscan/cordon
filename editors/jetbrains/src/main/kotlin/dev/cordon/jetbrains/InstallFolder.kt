package dev.cordon.jetbrains

import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.ZipFile

/** The folder the install check reads for a plugin being installed. Installing from disk hands the listener the archive the
 * person picked, not a folder, so an archive is unpacked into a temporary folder first; a folder is read where it is. An archive
 * that cannot be unpacked whole (an entry that leaves the folder, or more than the limits) is refused: the check then counts as
 * not done, and the fail mode decides. */
class InstallFolder(val folder: Path, private val temporary: Path?) : AutoCloseable {
    override fun close() {
        temporary?.toFile()?.deleteRecursively()
    }

    companion object {
        /** More than this many entries or bytes is refused rather than unpacked. */
        const val MAX_ENTRIES = 50_000
        const val MAX_BYTES = 512L * 1024 * 1024

        /** The folder to read for [path], or null when there is nothing there to read. */
        fun of(path: Path?): InstallFolder? {
            if (path == null) return null
            if (Files.isDirectory(path)) return InstallFolder(path, null)
            if (!Files.isRegularFile(path)) return null
            val into = Files.createTempDirectory("cordon-plugin-")
            try {
                unpack(path, into)
            } catch (problem: Exception) {
                into.toFile().deleteRecursively()
                throw problem
            }
            return InstallFolder(into, into)
        }

        private fun unpack(archive: Path, into: Path) {
            val root = into.toRealPath()
            var entries = 0
            var bytes = 0L
            ZipFile(archive.toFile()).use { zip ->
                for (entry in zip.entries()) {
                    entries += 1
                    if (entries > MAX_ENTRIES) throw IOException("the archive has more than $MAX_ENTRIES entries")
                    val target = root.resolve(entry.name).normalize()
                    if (!target.startsWith(root) || target == root) throw IOException("an entry leaves the folder: ${entry.name}")
                    if (entry.isDirectory) {
                        Files.createDirectories(target)
                        continue
                    }
                    Files.createDirectories(target.parent)
                    // Copied in pieces and stopped at the limit, so one entry that inflates without end never fills the disk.
                    zip.getInputStream(entry).use { input ->
                        Files.newOutputStream(target).use { output ->
                            val buffer = ByteArray(64 * 1024)
                            while (true) {
                                val read = input.read(buffer)
                                if (read < 0) break
                                bytes += read
                                if (bytes > MAX_BYTES) throw IOException("the archive unpacks to more than $MAX_BYTES bytes")
                                output.write(buffer, 0, read)
                            }
                        }
                    }
                }
            }
        }
    }
}
