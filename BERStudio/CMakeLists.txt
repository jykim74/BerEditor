cmake_minimum_required(VERSION 3.5)

project(BERStudio
    VERSION 1.0.0
    DESCRIPTION "BERStudio Application"
    LANGUAGES CXX )

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_INCLUDE_CURRENT_DIR ON)

# Set up AUTOMOC and some sensible defaults for runtime execution
# When using Qt 6.3, you can replace the code block below with
# qt_standard_project_setup()
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTOUIC ON)
set(CMAKE_AUTORCC ON)

add_definitions( -D_USE_LCN_SRV )
add_definitions( -D_STDLIB_PATCH )
#add_definitions( -D_AI )


set( OPENSSL "openssl35" )

find_package(QT NAMES Qt5 Qt6 REQUIRED COMPONENTS Core)
find_package(Qt${QT_VERSION_MAJOR} REQUIRED COMPONENTS Gui)
find_package(Qt${QT_VERSION_MAJOR} OPTIONAL_COMPONENTS Widgets)
find_package(Qt${QT_VERSION_MAJOR} OPTIONAL_COMPONENTS PrintSupport Widgets)
find_package(Qt${QT_VERSION_MAJOR} REQUIRED COMPONENTS Network)
find_package(Qt${QT_VERSION_MAJOR} REQUIRED COMPONENTS Help)

if(APPLE)
    SET(platform_specific_sources ${platform_specific_sources} mac_sparkle_support.mm)
    SET(platform_specific_headers ${platform_specific_headers} mac_sparkle_support.h)
    SET_SOURCE_FILES_PROPERTIES(mac_sparkle_support.mm PROPERTIES COMPILE_FLAGS -fobjc-arc)
    SET(SPARKLE_FRAMEWORK /usr/local/Sparkle.framework)
endif()

set(PROJECT_SRC
    about_dlg.cpp
    auto_update_service.cpp
    ber_applet.cpp
    ber_item.cpp
    ber_item_delegate.cpp
    ber_model.cpp
    ber_tray_icon.cpp
    ber_tree_view.cpp
    cavp_dlg.cpp
    cert_info_dlg.cpp
    cert_pvd_dlg.cpp
    pkcs7_dlg.cpp
    common.cpp
    crl_info_dlg.cpp
    data_converter_dlg.cpp
    dumpasn1.c
    edit_value_dlg.cpp
    enc_dec_dlg.cpp
    gen_hash_dlg.cpp
    gen_mac_dlg.cpp
    gen_otp_dlg.cpp
    get_uri_dlg.cpp
    i18n_helper.cpp
    make_ber_dlg.cpp
    decode_data_dlg.cpp
    key_agree_dlg.cpp
    key_man_dlg.cpp
    lcn_info_dlg.cpp
    main.cpp
    mainwindow.cpp
    num_converter_dlg.cpp
    oid_info_dlg.cpp
    pub_enc_dec_dlg.cpp
    settings_dlg.cpp
    settings_mgr.cpp
    sign_verify_dlg.cpp
    sss_dlg.cpp
    ssl_check_dlg.cpp
    csr_info_dlg.cpp
    vid_dlg.cpp
    make_value_dlg.cpp
    bn_calc_dlg.cpp
    ${platform_specific_sources}
)

set( PROJECT_HEADER
    about_dlg.h
    auto_update_service.h
    ber_applet.h
    ber_item.h
    ber_item_delegate.h
    ber_model.h
    ber_tray_icon.h
    ber_tree_view.h
    cavp_dlg.h
    cert_info_dlg.h
    cert_pvd_dlg.h
    pkcs7_dlg.h
    common.h
    crl_info_dlg.h
    data_converter_dlg.h
    edit_value_dlg.h
    enc_dec_dlg.h
    gen_hash_dlg.h
    gen_mac_dlg.h
    gen_otp_dlg.h
    get_uri_dlg.h
    i18n_helper.h
    make_ber_dlg.h
    decode_data_dlg.h
    key_agree_dlg.h
    key_man_dlg.h
    lcn_info_dlg.h
    mainwindow.h
    num_converter_dlg.h
    oid_info_dlg.h
    pub_enc_dec_dlg.h
    settings_dlg.h
    settings_mgr.h
    sign_verify_dlg.h
    singleton.h
    sss_dlg.h
    ssl_check_dlg.h
    csr_info_dlg.h
    vid_dlg.h
    make_value_dlg.h
    bn_calc_dlg.h
    ${platform_specific_headers}
)

set( PROJECT_FORM
    about_dlg.ui
    cavp_dlg.ui
    cert_info_dlg.ui
    cert_pvd_dlg.ui
    pkcs7_dlg.ui
    crl_info_dlg.ui
    data_converter_dlg.ui
    edit_value_dlg.ui
    enc_dec_dlg.ui
    gen_hash_dlg.ui
    gen_mac_dlg.ui
    gen_otp_dlg.ui
    get_uri_dlg.ui
    make_ber_dlg.ui
    decode_data_dlg.ui
    key_agree_dlg.ui
    key_man_dlg.ui
    lcn_info_dlg.ui
    mainwindow.ui
    num_converter_dlg.ui
    oid_info_dlg.ui
    pub_enc_dec_dlg.ui
    settings_dlg.ui
    sign_verify_dlg.ui
    sss_dlg.ui
    ssl_check_dlg.ui
    csr_info_dlg.ui
    vid_dlg.ui
    make_value_dlg.ui
    bn_calc_dlg.ui
)


set(PROJECT_SOURCES
    ${PROJECT_SRC} ${PROJECT_HEADER} ${PROJECT_FORM}
)

set(RESOURCE ${CMAKE_SOURCE_DIR}/berstudio.qrc)
qt5_add_resources(RESOURCE_ADDED ${RESOURCE})

add_executable(${PROJECT_NAME}
    ${PROJECT_SOURCES}
    ${RESOURCE_ADDED}
    bs.rc
    BERStudio_64.icns
    BERStudio.pro
    ../LICENSE
    key_pair_man_dlg.h key_pair_man_dlg.cpp key_pair_man_dlg.ui
    gen_key_pair_dlg.h gen_key_pair_dlg.cpp gen_key_pair_dlg.ui
    make_csr_dlg.h make_csr_dlg.cpp make_csr_dlg.ui
    ocsp_client_dlg.h ocsp_client_dlg.cpp ocsp_client_dlg.ui
    tsp_client_dlg.h tsp_client_dlg.cpp tsp_client_dlg.ui
    tst_info_dlg.h tst_info_dlg.cpp tst_info_dlg.ui
    cmp_client_dlg.h cmp_client_dlg.cpp cmp_client_dlg.ui
    scep_client_dlg.h scep_client_dlg.cpp scep_client_dlg.ui

    cert_man_dlg.h cert_man_dlg.cpp cert_man_dlg.ui
    passwd_dlg.h passwd_dlg.cpp passwd_dlg.ui
    new_passwd_dlg.h new_passwd_dlg.cpp new_passwd_dlg.ui
    hash_thread.h hash_thread.cpp
    mac_thread.h mac_thread.cpp
    enc_dec_thread.h enc_dec_thread.cpp
    sign_verify_thread.h sign_verify_thread.cpp
    ttlv_tree_item.h ttlv_tree_model.h ttlv_tree_view.h
    ttlv_tree_item.cpp ttlv_tree_model.cpp ttlv_tree_view.cpp
    decode_ttlv_dlg.h decode_ttlv_dlg.cpp decode_ttlv_dlg.ui
    edit_ttlv_dlg.h edit_ttlv_dlg.cpp edit_ttlv_dlg.ui
    ttlv_encoder_dlg.h ttlv_encoder_dlg.cpp ttlv_encoder_dlg.ui
    ttlv_client_dlg.h ttlv_client_dlg.cpp ttlv_client_dlg.ui
    make_ttlv_dlg.h make_ttlv_dlg.cpp make_ttlv_dlg.ui
    pri_key_info_dlg.h
    pri_key_info_dlg.cpp
    pri_key_info_dlg.ui

    name_dlg.h name_dlg.cpp name_dlg.ui
    cavp_dlg2.cpp
    ldt_hash_thread.h ldt_hash_thread.cpp
    cms_info_dlg.h cms_info_dlg.cpp cms_info_dlg.ui

    content_main.h content_main.cpp content_main.ui
    export_dlg.h export_dlg.cpp export_dlg.ui
    link_man_dlg.h link_man_dlg.cpp link_man_dlg.ui
    find_dlg.h find_dlg.cpp find_dlg.ui
    key_add_dlg.h key_add_dlg.cpp key_add_dlg.ui
    key_list_dlg.h key_list_dlg.cpp key_list_dlg.ui
    code_editor.h code_editor.cpp
    highlighter_xml.h highlighter_xml.cpp
    x509_compare_dlg.h x509_compare_dlg.cpp x509_compare_dlg.ui
    cert_id_dlg.h cert_id_dlg.cpp cert_id_dlg.ui
    acme_client_dlg.h acme_client_dlg.cpp acme_client_dlg.ui
    acme_object.h acme_object.cpp
    json_tree_dlg.h json_tree_dlg.cpp json_tree_dlg.ui
    revoke_reason_dlg.h revoke_reason_dlg.cpp revoke_reason_dlg.ui
    chall_test_dlg.h chall_test_dlg.cpp chall_test_dlg.ui
    one_list_dlg.h one_list_dlg.cpp one_list_dlg.ui
    two_list_dlg.h two_list_dlg.cpp two_list_dlg.ui
    doc_signer_dlg.h doc_signer_dlg.cpp doc_signer_dlg.ui
    time_stamp_dlg.h time_stamp_dlg.cpp time_stamp_dlg.ui
    ber_check_dlg.h ber_check_dlg.cpp ber_check_dlg.ui
    thread_work_dlg.h thread_work_dlg.cpp thread_work_dlg.ui
    data_input_dlg.h data_input_dlg.cpp data_input_dlg.ui
    make_pri_key_dlg.h make_pri_key_dlg.cpp make_pri_key_dlg.ui
    ber_compare_dlg.h ber_compare_dlg.cpp ber_compare_dlg.ui
    comp_tree.h comp_tree.cpp
    comp_model.h comp_model.cpp
    bin_view_dlg.h bin_view_dlg.cpp bin_view_dlg.ui
    text_view_dlg.h text_view_dlg.cpp text_view_dlg.ui
    pdf_signer_dlg.h pdf_signer_dlg.cpp pdf_signer_dlg.ui
    ocsp_rsp_dlg.h ocsp_rsp_dlg.cpp ocsp_rsp_dlg.ui
    cmp_info_dlg.h cmp_info_dlg.cpp cmp_info_dlg.ui
    est_client_dlg.h est_client_dlg.cpp est_client_dlg.ui
    sel_list_dlg.h sel_list_dlg.cpp sel_list_dlg.ui
    dns_check_dlg.h dns_check_dlg.cpp dns_check_dlg.ui
    make_dn_dlg.cpp make_dn_dlg.h make_dn_dlg.ui
    ai_assist.h ai_assist.cpp ai_dlg.h ai_dlg.cpp ai_settings_dlg.h ai_settings_dlg.cpp

)

target_link_options( ${PROJECT_NAME} PRIVATE -mwindows -MD )

# target_compile_definitions( ${PROJECT_NAME} PRIVATE JS_PRO )


if(WIN32)
    add_definitions( -DPDF_SIGN )
    include_directories( ../../PKILib
        "c:/msys64/mingw64/include"
        ../../lib/win64/winsparkle/include )

    message( STATUS ${CMAKE_BUILD_TYPE} )


   if( CMAKE_BUILD_TYPE STREQUAL "Debug" )
        target_link_directories( ${PROJECT_NAME} PRIVATE
        ../../PKILib/build/Desktop_Qt_5_15_2_MinGW_64_bit-Debug
        ../../lib/win64/debug/${OPENSSL}/lib64
        ../../lib/win64/winsparkle/lib
        ../../lib/win64/xmlsec1/xmlsec/bin
        ../../lib/win64/xmlsec1/libxml2/bin
        ../../lib/win64/qpdf/lib
        ../../lib/win64 )
    elseif( CMAKE_BUILD_TYPE STREQUAL "Release" )
        target_link_directories( ${PROJECT_NAME} PRIVATE
        ../../PKILib/build/Desktop_Qt_5_15_2_MinGW_64_bit-Release
        ../../lib/win64/${OPENSSL}/lib64
        ../../lib/win64/winsparkle/lib
        ../../lib/win64/xmlsec1/xmlsec/bin
        ../../lib/win64/xmlsec1/libxml2/bin
        ../../lib/win64/qpdf/lib
        ../../lib/win64 )
    endif()

    target_link_libraries(${PROJECT_NAME} PRIVATE
        Qt${QT_VERSION_MAJOR}::Widgets
	Qt${QT_VERSION_MAJOR}::PrintSupport
        Qt${QT_VERSION_MAJOR}::Gui
        Qt${QT_VERSION_MAJOR}::Network
        PKILib crypto ssl ltdl ldap lber ws2_32 WinSparkle xmlsec xmlsec-openssl xml2 qpdf z crypt32 )

    target_compile_definitions( ${PROJECT_NAME} PRIVATE _AUTO_UPDATE )

elseif(APPLE)
    add_definitions( -DPDF_SIGN )
    set(CMAKE_MACOSX_BUNDLE ON)
    set(CMAKE_MACOSX_RPATH ON)

    # The MACOSX_BUNDLE_ICON_FILE variable is added to the Info.plist
    # generated by CMake. This variable contains the .icns file name,
    # without the path.

    # And the following tells CMake where to find and install the file itself.

    set_source_files_properties(BERStudio_64.icns PROPERTIES MACOSX_PACKAGE_LOCATION Resources)

    set_target_properties( ${PROJECT_NAME} PROPERTIES
        MACOSX_BUNDLE true
        MACOSX_BUNDLE_ICON_FILE BERStudio_64.icns
        MACOSX_BUNDLE_INFO_PLIST ${CMAKE_CURRENT_SOURCE_DIR}/Info.plist )

    include_directories( ../../PKILib
        ../../lib/mac/${OPENSSL}/include
        /usr/local/include )

    if( CMAKE_BUILD_TYPE STREQUAL "Debug" )
        target_link_directories( ${PROJECT_NAME} PRIVATE
        ../../build-PKILib-Desktop_Qt_5_15_2_clang_64bit-Debug
        ../../lib/mac/debug/${OPENSSL}/lib
        /usr/local/lib )
    elseif( CMAKE_BUILD_TYPE STREQUAL "Release" )
        target_link_directories( ${PROJECT_NAME} PRIVATE
        ../../build-PKILib-Desktop_Qt_5_15_2_clang_64bit-Release
        ../../lib/mac/${OPENSSL}/lib
        /usr/local/lib )
    endif()

    target_link_libraries(${PROJECT_NAME} PRIVATE
        Qt${QT_VERSION_MAJOR}::Gui
        Qt${QT_VERSION_MAJOR}::Widgets
	Qt${QT_VERSION_MAJOR}::PrintSupport
        Qt${QT_VERSION_MAJOR}::Network
        PKILib crypto ssl ltdl ldap lber xmlsec1 xmlsec1-openssl xml2 qpdf z
        "-framework AppKit"
        "-framework Carbon"
        "-framework Foundation"
        "-framework ApplicationServices"
        "-framework Sparkle"
        "-framework Security"
        "-framework CoreFoundation"
    )

    target_compile_definitions( ${PROJECT_NAME} PRIVATE _AUTO_UPDATE )

elseif(LINUX)
    include_directories(
        ../../PKILib
        "/usr/local/include" )

    if(Debug)
        target_link_directories( ${PROJECT_NAME} PRIVATE
        ../../build-PKILib-Desktop_Qt_5_13_2_GCC_64bit-Debug
        ../../lib/win64/debug/${OPENSSL}/lib64
        "/usr/local/lib" )
    endif()

    if(NOT Debug)
        target_link_directories( ${PROJECT_NAME} PRIVATE
        ../../build-PKILib-Desktop_Qt_5_13_2_GCC_64bit-Release
        ../../PKILib/lib/win64/${OPENSSL}/lib64
        "/usr/local/lib" )
    endif()

    target_link_libraries(${PROJECT_NAME} PRIVATE
        Qt${QT_VERSION_MAJOR}::Gui
        Qt${QT_VERSION_MAJOR}::Widgets
	Qt${QT_VERSION_MAJOR}::PrintSupport
        Qt${QT_VERSION_MAJOR}::Network
        PKILib crypto ssl ltdl ldap lber xmlsec xmlsec-openssl xml2 )
endif()

target_compile_definitions( ${PROJECT_NAME} PRIVATE
    BER_STUDIO_VERSION=${PROJECT_VERSION}
    QT_DEPRECATED_WARNINGS
)

#qt_create_translation(${PROJECT_NAME}
#    TS_FILES
#        i18n/berstudio_ko_KR.ts
#        i18n/berstudio_ja_JP.ts
#    RESOURCE_PREFIX "/i18n"      # .qm 파일을 리소스 :/i18n/ 에 넣음
#)


find_package(Qt${QT_VERSION_MAJOR} REQUIRED COMPONENTS Widgets LinguistTools)

set(TS_FILES
    i18n/berstudio_ko_KR.ts
    i18n/berstudio_de_DE.ts
    i18n/berstudio_es_ES.ts
    i18n/berstudio_ja_JP.ts
    i18n/berstudio_zh_CN.ts
)

qt5_add_translation(QM_FILES ${TS_FILES})
target_sources(${PROJECT_NAME} PRIVATE ${QM_FILES})


if(WIN32)
    install( TARGETS ${PROJECT_NAME} RUNTIME DESTINATION bin )
elseif(APPLE)
    install( TARGETS ${PROJECT_NAME} BUNDLE DESTINATION . RUNTIME DESTINATION . )
elseif(LINUX)
    install( TARGETS ${PROJECT_NAME} RUNTIME_DESTINATION bin )
endif()
