// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef __IO_H__
#define __IO_H__

#include <cdoc/CDoc.h>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <unordered_set>
#include <vector>

namespace libcdoc {

struct DataSource;
class ExclusiveOutputFile;

/**
 * @brief The DataConsumer class
 *
 * An abstact base class for ouput objects
 */
struct CDOC_EXPORT DataConsumer {
	DataConsumer() = default;
	virtual ~DataConsumer() = default;

	/**
	 * @brief write write bytes to output object
	 *
	 * The following invariant holds:
	 * If there was no error then result == size
	 * If there was an error then result < 0
	 * @param src source block
	 * @param size the number of bytes to write
	 * @return size or error code
	 */
    virtual result_t write(const uint8_t *src, size_t size) noexcept = 0;
	/**
     * @brief informs DataConsumer that the writing is finished
	 * @return error code or OK
	 */
    virtual result_t close() noexcept = 0;
	/**
	 * @brief checks whether DataSource is in error state
     * @return true if error state
	 */
    virtual bool isError() noexcept = 0;
	/**
     * @brief get textual description of the last error
	 *
	 * Implementation can decide whether to store the actual error string or
     * return the generic text based on error code. It is undefined what will
	 * be returned if the last error code is not the one used as the argument.
	 * @param code the last returned error code
	 * @return error text
	 */
	virtual std::string getLastErrorStr(result_t code) const;
    /**
     * @brief write all bytes in vector
     * @param src a vector
     * @return vector size or error code
     */
    result_t write(const std::vector<uint8_t>& src) noexcept {
		return write(src.data(), src.size());
	}
    /**
     * @brief write all bytes in string
     * @param src a string
     * @return string length or error code
     */
    result_t write(const std::string& src) noexcept {
		return write((const uint8_t *) src.data(), src.size());
	}
    /**
     * @brief write all data from input object
     *
     * Copies all bytes from input source (until EOF or error) to the consumer. If error occurs
     * while reading source, the source objects' error code is returned.
     * @param src the input DataSource
     * @return the number of bytes copied or error
     */
    result_t writeAll(DataSource& src) noexcept;

	DataConsumer (const DataConsumer&) = delete;
	DataConsumer& operator= (const DataConsumer&) = delete;
};

/**
 * @brief The DataSource class
 *
 * An abstact base class for input objects
 */
struct CDOC_EXPORT DataSource {
	DataSource() = default;
	virtual ~DataSource() = default;

	/**
     * @brief set stream input pointer
	 *
	 * Positions the read pointer at the specific distance from the stream start.
	 * If the stream does not support seeking NOT_IMPLEMENTED is returned.
	 * @param pos the position from the beggining of data
	 * @return error code or OK
	 */
    virtual result_t seek(size_t pos) { return NOT_IMPLEMENTED; }
	/**
     * @brief read bytes from input object
	 *
	 * The following invariant holds:
     * - if there is neither error nor eof then result == size
     * - if there is no errors but end of stream is reached then 0 <= result <= size
     * - if there is error then result < 0
	 * @param dst the destination block
	 * @param size the number of bytes to read
     * @return the number of bytes read or error code
	 */
    virtual result_t read(uint8_t *dst, size_t size) noexcept { return NOT_IMPLEMENTED; }
    /**
     * @brief check whether DataConsumer is in error state
     * @return true if error state
     */
    virtual bool isError() noexcept { return true; }
    /**
     * @brief check whether DataConsumer is reached to the end of data
     * @return true if end of stream
     */
    virtual bool isEof() noexcept { return true; }
    /**
     * @brief get textual description of the last error
     *
     * Implementation can decide whether to store the actual error string or
     * return the generic text based on error code. It is undefined what will
     * be returned if the last error code is not the one used as the argument.
     * @param code the last returned error code
     * @return error text
     */
    virtual std::string getLastErrorStr(result_t code) const;

    /**
     * @brief skip specified number of bytes
     *
     * The following invariant holds:
     * - if there is neither error nor eof then result == size
     * - if there is no errors but end of stream is reached then 0 <= result <= size
     * - if there is error then result < 0
     * @param size the number of bytes to skip
     * @return the number of bytes skipped
     */
    result_t skip(size_t size);
    /**
     * @brief read all data and writes to output object
     *
     * Copies all bytes (until EOF or error) to the output object. If error occurs
     * while writing data, the destination objects' error code is returned.
     * @param dst the destination DataConsumer
     * @return error code or OK
     */
    result_t readAll(DataConsumer& dst) noexcept {
		return dst.writeAll(*this);
	}

	DataSource (const DataSource&) = delete;
	DataSource& operator= (const DataSource&) = delete;
};

/**
 * @brief An abstract base class for multi-stream consumers
 *
 * A new sub-stream is created by open and finished either by the next open or by closing
 * the whole stream.
 *
 */
struct CDOC_EXPORT MultiDataConsumer : public DataConsumer {
	virtual ~MultiDataConsumer() = default;
    /**
     * @brief create a new named sub-stream
     *
     * Creates a new named sub-stream. It is up to implementation to handle the name and optional size.
     * @param name the name of sub-stream
     * @param size the size of sub-stream or -1 if unknown at creation time
     * @return error code or OK
     */
    virtual result_t open(const std::string& name, int64_t size) = 0;
};

/**
 * @brief An abstract base class for multi-stream sources
 *
 * A next sub-stream is made available by nextFile. The initial state of MultiDataSource does
 * not have any sub-stream open (i.e. the to get the first one, nextFile has to be called).
 */
struct CDOC_EXPORT MultiDataSource : public DataSource {
    virtual result_t getNumComponents() { return NOT_IMPLEMENTED; }
    virtual result_t next(std::string& name, int64_t& size) = 0;
    result_t next(FileInfo& info) { return next(info.name, info.size); }
};

struct CDOC_EXPORT IStreamSource : public DataSource {
	IStreamSource(std::istream *ifs, bool take_ownership = false) : _ifs(ifs), _owned(take_ownership) {}
	IStreamSource(const std::string& path);
	~IStreamSource() {
        if (_owned) delete _ifs;
	}

    result_t seek(size_t pos) override {
        if(_ifs->bad()) return INPUT_STREAM_ERROR;
        _ifs->clear();
		_ifs->seekg(pos);
        return _ifs->bad() ? INPUT_STREAM_ERROR : OK;
	}

    result_t read(uint8_t *dst, size_t size) noexcept override try {
		_ifs->read((char *) dst, size);
		return (_ifs->bad()) ? INPUT_STREAM_ERROR : _ifs->gcount();
    } catch(...) {
        return INPUT_STREAM_ERROR;
	}

    bool isError() noexcept override { return _ifs->bad(); }
    bool isEof() noexcept override { return _ifs->eof(); }
protected:
	std::istream *_ifs;
	bool _owned;
};

struct CDOC_EXPORT OStreamConsumer : public DataConsumer {
	static constexpr int STREAM_ERROR = -500;

	OStreamConsumer(std::ostream *ofs, bool take_ownership = false) : _ofs(ofs), _owned(take_ownership) {}
	OStreamConsumer(const std::string& path);
	~OStreamConsumer() {
		if (_owned) delete _ofs;
	}

    result_t write(const uint8_t *src, size_t size) noexcept override {
		_ofs->write((const char *) src, size);
		return (_ofs->bad()) ? OUTPUT_STREAM_ERROR : size;
	}

    result_t close() noexcept override {
		_ofs->flush();
        return (_ofs->bad()) ? OUTPUT_STREAM_ERROR : OK;
	}

    bool isError() noexcept override { return _ofs->bad(); }
protected:
	std::ostream *_ofs;
	bool _owned;
};

struct CDOC_EXPORT VectorSource : public DataSource {
    VectorSource(const std::vector<uint8_t>& data) : _data(data) {}

    result_t seek(size_t pos) override {
		if (pos > _data.size()) return INPUT_STREAM_ERROR;
		_ptr = pos;
        return OK;
	}

    result_t read(uint8_t *dst, size_t size) noexcept override {
		size = std::min<size_t>(size, _data.size() - _ptr);
		std::copy_n(_data.cbegin() + _ptr, size, dst);
		_ptr += size;
		return size;
	}

    bool isError() noexcept override { return false; }
    bool isEof() noexcept override { return _ptr >= _data.size(); }
protected:
	const std::vector<uint8_t>& _data;
    size_t _ptr{0};
};

struct CDOC_EXPORT VectorConsumer : public DataConsumer {
	VectorConsumer(std::vector<uint8_t>& data) : _data(data) {}
    result_t write(const uint8_t *src, size_t size) noexcept final try {
		_data.insert(_data.end(), src, src + size);
		return size;
    } catch(...) {
        return OUTPUT_STREAM_ERROR;
	}
    result_t close() noexcept final { return OK; }
    bool isError() noexcept final { return false; }
protected:
    std::vector<uint8_t>& _data;
};

struct CDOC_EXPORT FileListConsumer : public MultiDataConsumer {
    FileListConsumer(const std::string& base_path);
    ~FileListConsumer() override;

    result_t write(const uint8_t *src, size_t size) noexcept final;
    result_t close() noexcept final;
    bool isError() noexcept final;
    result_t open(const std::string &name, int64_t size) final;

    /**
     * @brief Delete all files created by open() so far.
     *
     * Delete-on-abort (CDOC2 spec §5.3.2): callers invoke this when
     * extraction aborts with a payload integrity failure or a name policy
     * violation, so partially extracted files do not remain on disk.
     */
    void removeCreated();

protected:
	std::filesystem::path base;
    // Pimpl: ExclusiveFile.h is library-private (not in PUBLIC_HEADERS),
    // and the writer's layout depends on the standard library capabilities
    // of the *library* build (std::ios::noreplace availability). Holding it
    // by value would make sizeof(FileListConsumer) depend on the consumer's
    // own compiler settings and break the ABI; a pointer keeps this public
    // layout fixed.
	std::unique_ptr<ExclusiveOutputFile> ofs;
    // Case-folded dedup keys of all opened names; clashes are renamed.
    std::map<std::string, size_t> _names;
    // Files created during this run, in creation order (for removeCreated).
    std::vector<std::filesystem::path> _created;
};

struct CDOC_EXPORT FileListSource : public MultiDataSource {
	FileListSource(const std::string& base, const std::vector<std::string>& files) : FileListSource(base, files, false) {}
	/**
	 * @param base directory the file paths are relative to
	 * @param files file paths
	 * @param allow_pathnames preserve clean relative paths (dir/sub/file.txt)
	 *        as entry names instead of stripping to the basename. Absolute
	 *        paths and ".." components are still rejected.
	 */
	FileListSource(const std::string& base, const std::vector<std::string>& files, bool allow_pathnames);
    result_t read(uint8_t *dst, size_t size) noexcept final;
    bool isError() noexcept final;
    bool isEof() noexcept final;
    result_t getNumComponents() final;
    result_t next(std::string& name, int64_t& size) final;
protected:
	std::filesystem::path _base;
	const std::vector<std::string>& _files;
	bool _allow_pathnames = false;
    int64_t _current = -1;
	std::ifstream _ifs;
	std::map<std::string, size_t> _names;
};

} // namespace libcdoc

#endif // IO_H
