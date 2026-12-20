
list(APPEND srcs PwDialogMock.h importPEM.cpp main.cpp main.h
	newKey.cpp pem.cpp export.cpp renewal.cpp validity.cpp mlkem.cpp
	compare.cpp)

list(TRANSFORM srcs PREPEND ${PROJECT_SOURCE_DIR}/test/)

add_executable(testxca img/imgres.qrc ${srcs}
		${UI_FILES} ${PROJECT_BINARY_DIR}/local.h)

add_test(NAME testxca COMMAND testxca)
set_tests_properties(testxca PROPERTIES LABELS gui)
add_dependencies(tests testxca)
target_link_libraries(testxca ${ASAN_LIB} ${QT}::Test xcalib)
target_link_options(testxca PRIVATE -pthread)

if(BUILD_TESTING)
  add_library(mock_pkcs11 MODULE EXCLUDE_FROM_ALL test/mock_pkcs11.cpp)
  set_target_properties(mock_pkcs11 PROPERTIES CXX_VISIBILITY_PRESET default
    AUTOMOC OFF AUTOUIC OFF AUTORCC OFF)
  add_executable(test_token EXCLUDE_FROM_ALL test/test_token.cpp)
  set_target_properties(test_token PROPERTIES MACOSX_BUNDLE FALSE)
  target_link_libraries(test_token PRIVATE ${QT}::Test xcalib)
  target_link_options(test_token PRIVATE -pthread)
  if(ADDRESS_SANITIZER)
    target_link_options(mock_pkcs11 PRIVATE ${ASAN_LIB})
  endif()
  if(APPLE)
    target_link_libraries(test_token PRIVATE ${IOKIT_LIBRARY} ${COREFOUNDATION_LIBRARY})
  endif()
  target_compile_definitions(test_token PRIVATE MOCK_PKCS11="$<TARGET_FILE:mock_pkcs11>")
  add_dependencies(test_token mock_pkcs11)
  add_dependencies(tests test_token)
  add_test(NAME test_token COMMAND test_token)
  set_tests_properties(test_token PROPERTIES LABELS console
    ENVIRONMENT "QT_QPA_PLATFORM=offscreen" TIMEOUT 60)
  # windeployqt only deploys the Windows platform plugin next to xca.
  if(WIN32 AND TARGET ${QT}::QOffscreenIntegrationPlugin)
    set_property(TEST test_token APPEND PROPERTY ENVIRONMENT
      "QT_QPA_PLATFORM_PLUGIN_PATH=$<TARGET_FILE_DIR:${QT}::QOffscreenIntegrationPlugin>")
  endif()
endif()

if (APPLE)
  target_link_libraries(testxca
	${IOKIT_LIBRARY} ${COREFOUNDATION_LIBRARY}
  )
endif()
