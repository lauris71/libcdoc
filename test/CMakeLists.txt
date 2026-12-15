# SPDX-FileCopyrightText: Estonian Information System Authority
# SPDX-License-Identifier: LGPL-2.1-or-later

add_executable(unittests
    libcdoc_boost.cpp
    ../cdoc/Crypto.cpp
    ../cdoc/DDocReader.cpp
    ../cdoc/DDocWriter.cpp
    ../cdoc/Tar.cpp
    ../cdoc/XmlReader.cpp
    ../cdoc/XmlWriter.cpp
    ../cdoc/Utils.cpp
)

target_link_libraries(unittests
    OpenSSL::SSL
    LibXml2::LibXml2
    cdoc
    Boost::unit_test_framework
    ZLIB::ZLIB
)

add_test(NAME unittests
    COMMAND ${CMAKE_CURRENT_BINARY_DIR}/unittests --build_info=YES --report_level=no
    WORKING_DIRECTORY ${PROJECT_SOURCE_DIR}/test
)
if(WIN32)
    set_tests_properties(unittests PROPERTIES
        ENVIRONMENT "PATH=$<TARGET_FILE_DIR:cdoc>;$ENV{PATH}"
    )
endif()
