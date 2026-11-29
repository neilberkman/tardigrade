/* SPDX-License-Identifier: Apache-2.0 */
.syntax unified
.thumb
.text
.word 0x20002000
.word app
.global app
.thumb_func
app:
    b app
